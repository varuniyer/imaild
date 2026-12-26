package main

import (
	"fmt"
	"time"
)

// The chart's viewBox is chartWidth wide, and its tallest bar is plotHeight above the baseline.
const (
	chartWidth = 600
	plotHeight = 110
	baseline   = 120
)

// A bar is one day: the path of each segment, nil for a count of zero, and the text of its tooltip.
type bar struct {
	X, Width               float64
	PassedPath, FailedPath *string
	Title                  string
}

// A chart has one bar a day in a viewBox of Width by Height, its bars standing on Baseline. Peak is the
// largest total of one day.
type chart struct {
	Width, Height, Baseline int
	Peak                    uint64
	First, Last             string
	Bars                    []bar
}

// segmentPath draws a segment from bottom up to top, its upper corners rounded when it ends the bar.
func segmentPath(x, width, bottom, top float64, rounded bool) string {
	radius := 0.0
	if rounded {
		radius = min(4, width/2, bottom-top)
	}
	return fmt.Sprintf("M%.1f %.1fV%.1fQ%.1f %.1f %.1f %.1fH%.1fQ%.1f %.1f %.1f %.1fV%.1fZ",
		x, bottom, top+radius, x, top, x+radius, top, x+width-radius, x+width, top, x+width, top+radius, bottom)
}

// dailyChart stacks each day's failures on its passes, 2 units apart.
func dailyChart(days []tally, first time.Time) chart {
	drawn := chart{Width: chartWidth, Height: baseline + 1, Baseline: baseline, First: first.Format(time.DateOnly), Last: first.AddDate(0, 0, len(days)-1).Format(time.DateOnly)}
	for _, day := range days {
		drawn.Peak = max(drawn.Peak, day.Total())
	}
	slot := float64(chartWidth) / float64(len(days))
	width := min(24, slot-2)
	for index, day := range days {
		drawnBar := bar{X: float64(index) * slot, Width: slot,
			Title: fmt.Sprintf("%s: %d passed, %d failed", first.AddDate(0, 0, index).Format(time.DateOnly), day.Passed, day.Failed)}
		left := drawnBar.X + (slot-width)/2
		bottom := float64(baseline)
		if day.Passed > 0 {
			top := bottom - max(2, plotHeight*float64(day.Passed)/float64(drawn.Peak))
			path := segmentPath(left, width, bottom, top, day.Failed == 0)
			drawnBar.PassedPath = &path
			bottom = top - 2
		}
		if day.Failed > 0 {
			// A day with a failure keeps a segment that the eye can find.
			path := segmentPath(left, width, bottom, bottom-max(3, plotHeight*float64(day.Failed)/float64(drawn.Peak)), true)
			drawnBar.FailedPath = &path
		}
		drawn.Bars = append(drawn.Bars, drawnBar)
	}
	return drawn
}
