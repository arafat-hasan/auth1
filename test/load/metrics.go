package main

import (
	"fmt"
	"io"

	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"github.com/prometheus/common/model"
)

// scrape is one reading of a replica's /metrics.
type scrape map[string]*dto.MetricFamily

func parseScrape(r io.Reader) (scrape, error) {
	parser := expfmt.NewTextParser(model.UTF8Validation)
	s, err := parser.TextToMetricFamilies(r)
	if err != nil {
		return nil, fmt.Errorf("read the metrics: %w", err)
	}
	return s, nil
}

// counter adds up the series of a counter whose label has the value, or all of them without a label. A
// series that is not there counts 0.
func (s scrape) counter(name, label, value string) float64 {
	var sum float64
	for _, m := range s[name].GetMetric() {
		matches := label == ""
		for _, l := range m.GetLabel() {
			matches = matches || (l.GetName() == label && l.GetValue() == value)
		}
		if matches {
			sum += m.GetCounter().GetValue()
		}
	}
	return sum
}

// histogram is a histogram's values: how many were at most each bound, the last of which is +Inf.
type histogram struct {
	Bounds, AtMost []float64
	Count, Sum     float64
}

// histogram returns a histogram without labels; empty when it has no value yet.
func (s scrape) histogram(name string) histogram {
	var h histogram
	for _, m := range s[name].GetMetric() {
		h.Count, h.Sum = float64(m.GetHistogram().GetSampleCount()), m.GetHistogram().GetSampleSum()
		for _, b := range m.GetHistogram().GetBucket() {
			h.Bounds, h.AtMost = append(h.Bounds, b.GetUpperBound()), append(h.AtMost, float64(b.GetCumulativeCount()))
		}
	}
	return h
}

// combine returns h + sign × o, of two readings with the same bounds, or one of them empty.
func (h histogram) combine(o histogram, sign float64) histogram {
	out := histogram{Bounds: h.Bounds, Count: h.Count + sign*o.Count, Sum: h.Sum + sign*o.Sum}
	if len(out.Bounds) == 0 {
		out.Bounds = o.Bounds
	}
	out.AtMost = make([]float64, len(out.Bounds))
	for i := range out.AtMost {
		if i < len(h.AtMost) {
			out.AtMost[i] += h.AtMost[i]
		}
		if i < len(o.AtMost) {
			out.AtMost[i] += sign * o.AtMost[i]
		}
	}
	return out
}

func (h histogram) plus(o histogram) histogram  { return h.combine(o, 1) }
func (h histogram) minus(o histogram) histogram { return h.combine(o, -1) }

// quantile returns the value that the share q of the values does not exceed, as PromQL's
// histogram_quantile estimates it: evenly spread within a bucket, and at most the last finite bound. Its
// error is the bucket's width.
func (h histogram) quantile(q float64) float64 {
	rank, below, from := q*h.Count, 0.0, 0.0
	if h.Count <= 0 {
		return 0
	}
	for i, n := range h.AtMost {
		if n >= rank && n > below {
			if i == len(h.AtMost)-1 { // +Inf
				return from
			}
			return from + (h.Bounds[i]-from)*(rank-below)/(n-below)
		}
		below = n
		if i < len(h.Bounds)-1 {
			from = h.Bounds[i]
		}
	}
	return from
}
