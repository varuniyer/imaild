package main

import (
	_ "embed"
	"html/template"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"
)

//go:embed page.html
var pageText string

var page = template.Must(template.New("reports").Funcs(template.FuncMap{
	"day":    func(moment time.Time) string { return moment.UTC().Format(time.DateOnly) },
	"passed": passed,
}).Parse(pageText))

// pageHandler serves the summary of the last 30 days, or of the 7 or 90 that the days parameter names.
func pageHandler(reports *reportStore, now func() time.Time) http.Handler {
	router := http.NewServeMux()
	router.HandleFunc("GET /{$}", func(response http.ResponseWriter, request *http.Request) {
		days, err := strconv.Atoi(request.URL.Query().Get("days"))
		if err != nil || !slices.Contains([]int{7, 30, 90}, days) {
			days = 30
		}
		// The reports are strangers' text, so the page's policy permits inline styles and blocks every other resource.
		response.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
		response.Header().Set("Content-Type", "text/html; charset=utf-8")
		if err := page.Execute(response, summarize(reports.newestFirst(), days, now())); err != nil {
			log.Print(err)
		}
	})
	return router
}
