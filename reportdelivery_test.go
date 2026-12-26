package main

import (
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportDelivery(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "deliveries")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusOK
	received := []string{}
	go http.Serve(listener, http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		content, _ := io.ReadAll(request.Body)
		received = append(received, request.Method+" "+request.URL.Path+" "+string(content))
		response.WriteHeader(status)
	}))
	t.Cleanup(func() { listener.Close() })
	data, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	receiving := &backend{hostname: serverName, store: data, recipients: map[string]bool{"example.org": true}, resolver: fakeResolver{},
		reports: newReportServer(socket, "Reports@example.org")}
	const content = "From: sender@client.invalid\r\n\r\nA report.\r\n"
	for _, delivery := range []struct {
		name       string
		status     int
		recipients []string
		code       int
		stored     int
		handedOver int
	}{
		{"report", http.StatusOK, []string{"reports@example.org"}, 0, 0, 1},
		{"refused report", http.StatusUnprocessableEntity, []string{"reports@example.org"}, 550, 0, 1},
		{"failing report server", http.StatusInternalServerError, []string{"reports@example.org"}, 451, 0, 1},
		{"other recipient", http.StatusOK, []string{"me@example.org"}, 0, 1, 0},
		{"both", http.StatusOK, []string{"reports@example.org", "me@example.org"}, 0, 1, 1},
		{"both, refused", http.StatusUnprocessableEntity, []string{"reports@example.org", "me@example.org"}, 0, 1, 1},
	} {
		status, received = delivery.status, nil
		inbox, err := data.mailbox("INBOX")
		if err != nil {
			t.Fatal(err)
		}
		before := len(storedUIDs(t, inbox))
		session := &deliverySession{backend: receiving, connection: &serverConnection{peer: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1)}, helo: "client.invalid"}}
		session.mail("sender@client.invalid")
		for _, recipient := range delivery.recipients {
			session.rcpt(recipient)
		}
		code := 0
		if refusal := session.data([]byte(content)); refusal != nil {
			code = refusal.code
		}
		if stored := len(storedUIDs(t, inbox)) - before; code != delivery.code || stored != delivery.stored || len(received) != delivery.handedOver {
			t.Errorf("%s: reply %d, %d stored, %d handed over", delivery.name, code, stored, len(received))
		}
		for _, request := range received {
			if !strings.HasPrefix(request, "POST /messages From: sender@client.invalid") {
				t.Errorf("%s: %q", delivery.name, request)
			}
		}
	}
}
