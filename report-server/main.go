// The report-server command keeps the DMARC and TLS reports that SoloMail hands it and shows them
// on a web page. It runs apart from SoloMail, so a flaw in reading a report stays away from the mail.
package main

import (
	"errors"
	"flag"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// messageBytes is the size of the largest report message, and requestTime bounds each request.
const (
	messageBytes = 10 << 20
	requestTime  = time.Minute
)

// deliveryHandler takes each message of a report address from SoloMail. A 4xx answer tells SoloMail
// to refuse the message for good, and a 5xx answer to have its sender try again.
func deliveryHandler(reports *reportStore) http.Handler {
	router := http.NewServeMux()
	// The handler reads one message at a time, which bounds the memory that the reading takes.
	reading := make(chan struct{}, 1)
	router.HandleFunc("POST /messages", func(response http.ResponseWriter, request *http.Request) {
		reading <- struct{}{}
		defer func() { <-reading }()
		content, err := io.ReadAll(http.MaxBytesReader(response, request.Body, messageBytes))
		if err == nil {
			err = reports.add(content, request.Header.Get(dkimDomainsField))
		}
		var tooLarge *http.MaxBytesError
		switch {
		case errors.As(err, &tooLarge):
			http.Error(response, err.Error(), http.StatusRequestEntityTooLarge)
		case errors.Is(err, errNoReport):
			http.Error(response, err.Error(), http.StatusUnprocessableEntity)
		case err != nil:
			log.Print(err)
			http.Error(response, "The server failed to store the message.", http.StatusInternalServerError)
		}
	})
	return router
}

var page = template.Must(template.New("reports").Funcs(template.FuncMap{
	"day":     func(moment time.Time) string { return moment.UTC().Format(time.DateOnly) },
	"passing": func(dkim, spf string) bool { return dkim == "pass" || spf == "pass" },
}).Parse(`<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>Mail reports</title>
<style>
:root { color-scheme: light dark; font-family: system-ui, sans-serif }
table { border-collapse: collapse; display: block; overflow-x: auto }
th, td { border: 1px solid; padding: 0.25em 0.5em; text-align: left }
.failure { font-weight: bold; color: #c00 }
</style>
<h1>DMARC</h1>
<table>
<tr><th>Day</th><th>Reporter</th><th>DKIM verified for</th><th>Domain</th><th>From</th><th>Source</th><th>Messages</th><th>DKIM</th><th>SPF</th><th>Disposition</th></tr>
{{range .}}{{with $stored := .}}{{with .DMARC}}{{$report := .}}{{range .Records}}
<tr{{if not (passing .DKIM .SPF)}} class="failure"{{end}}><td>{{day $report.Begin.Time}}</td><td>{{$report.Organization}}</td><td>{{$stored.DKIMDomains}}</td><td>{{$report.Domain}}</td><td>{{.From}}</td><td>{{.Source}}</td><td>{{.Count}}</td><td>{{.DKIM}}</td><td>{{.SPF}}</td><td>{{.Disposition}}</td></tr>
{{- end}}{{end}}{{end}}{{end}}
</table>
<h1>SMTP TLS</h1>
<table>
<tr><th>Day</th><th>Reporter</th><th>DKIM verified for</th><th>Domain</th><th>Policy</th><th>Successful sessions</th><th>Failed sessions</th><th>Failures</th></tr>
{{range .}}{{with $stored := .}}{{with .TLS}}{{$report := .}}{{range .Policies}}
<tr{{if .Summary.Failures}} class="failure"{{end}}><td>{{day $report.Range.Start}}</td><td>{{$report.Organization}}</td><td>{{$stored.DKIMDomains}}</td><td>{{.Policy.Domain}}</td><td>{{.Policy.Type}}</td><td>{{.Summary.Successes}}</td><td>{{.Summary.Failures}}</td><td>{{range .FailureDetails}}{{.Result}} from {{.Source}}: {{.Sessions}}<br>{{end}}</td></tr>
{{- end}}{{end}}{{end}}{{end}}
</table>
</html>
`))

func pageHandler(reports *reportStore) http.Handler {
	router := http.NewServeMux()
	router.HandleFunc("GET /{$}", func(response http.ResponseWriter, _ *http.Request) {
		// The reports are strangers' text, so the page's policy permits inline styles and blocks every other resource.
		response.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := page.Execute(response, reports.newestFirst()); err != nil {
			log.Print(err)
		}
	})
	return router
}

// listen returns the listener of an inherited descriptor, written fd/N, or a new one.
func listen(network, address string) (net.Listener, error) {
	number, inherits := strings.CutPrefix(address, "fd/")
	if !inherits {
		return net.Listen(network, address)
	}
	descriptor, err := strconv.ParseUint(number, 10, 31)
	if err != nil {
		return nil, err
	}
	socket := os.NewFile(uintptr(descriptor), address)
	defer socket.Close()
	return net.FileListener(socket)
}

func main() {
	dataDirectory := flag.String("data-directory", "", "directory that holds the reports")
	deliveries := flag.String("delivery-listen", "", "path of the Unix socket that takes SoloMail's messages, or fd/N for an inherited socket")
	pages := flag.String("page-listen", "127.0.0.1:8025", "address to serve the page on over HTTP, or fd/N for an inherited socket")
	capacity := flag.Int("report-capacity", 1000, "number of the newest reports to keep, at least 1")
	flag.Parse()
	if *dataDirectory == "" || *deliveries == "" || *capacity < 1 {
		flag.Usage()
		os.Exit(2)
	}
	// Each inherited socket is taken before a file of this program's own can take its number.
	deliveryListener, err := listen("unix", *deliveries)
	if err != nil {
		log.Fatal(err)
	}
	pageListener, err := listen("tcp", *pages)
	if err != nil {
		log.Fatal(err)
	}
	reports, err := openReportStore(*dataDirectory, *capacity)
	if err != nil {
		log.Fatal(err)
	}
	serve := func(listener net.Listener, handler http.Handler) {
		log.Fatal((&http.Server{Handler: handler, ReadTimeout: requestTime, WriteTimeout: requestTime}).Serve(listener))
	}
	go serve(deliveryListener, deliveryHandler(reports))
	serve(pageListener, pageHandler(reports))
}
