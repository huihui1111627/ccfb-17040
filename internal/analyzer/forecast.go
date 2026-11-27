package analyzer

import (
	"math"
	"time"

	"disklab/internal/sim"
)

// Forecast predicts when the device reaches 100% based on recent growth.
type Forecast struct {
	// RecentGrowthBPS is device-wide growth over the analysis window.
	RecentGrowthBPS float64 `json:"recent_growth_bps"`
	// OrphanGrowthBPS isolates growth attributable to deleted-but-open files.
	OrphanGrowthBPS float64 `json:"orphan_growth_bps"`
	// SecondsToFill uses linear projection from current usage.
	SecondsToFill float64 `json:"seconds_to_fill"`
	// FillAt is the projected wall-clock time (virtual clock).
	FillAt time.Time `json:"fill_at"`
	// Confidence reflects R^2 of the linear fit; low confidence => noisy/flat.
	Confidence float64 `json:"confidence"`
	// Alert says whether the projected fill is inside the alert horizon.
	Alert bool `json:"alert"`
}

// AlertHorizonSeconds is the look-ahead window for proactive alerting.
const AlertHorizonSeconds = 6 * 3600 // six virtual hours

// ForecastFit performs an ordinary least-squares fit over the last window
// samples of device usage, then projects the time to capacity.
func ForecastFit(e *sim.Engine, windowTicks int) Forecast {
	samples := e.Samples()
	if windowTicks <= 0 || windowTicks > len(samples) {
		windowTicks = len(samples)
	}
	recent := samples[len(samples)-windowTicks:]
	n := float64(len(recent))

	// OLS: used = slope*tick + intercept.
	var sumX, sumY, sumXY, sumXX float64
	for _, s := range recent {
		x := float64(s.Tick)
		y := float64(s.DeviceUsed)
		sumX += x
		sumY += y
		sumXY += x * y
		sumXX += x * x
	}
	denom := n*sumXX - sumX*sumX
	var slopePerTick float64
	if denom != 0 {
		slopePerTick = (n*sumXY - sumX*sumY) / denom
	}
	growthBPS := slopePerTick / sim.TickSeconds

	// R^2 confidence.
	meanY := sumY / n
	var ssRes, ssTot float64
	for _, s := range recent {
		pred := slopePerTick*float64(s.Tick) + (meanY - slopePerTick*(sumX/n))
		ssRes += (float64(s.DeviceUsed) - pred) * (float64(s.DeviceUsed) - pred)
		ssTot += (float64(s.DeviceUsed) - meanY) * (float64(s.DeviceUsed) - meanY)
	}
	confidence := 1.0
	if ssTot > 0 {
		confidence = 1 - ssRes/ssTot
		if confidence < 0 {
			confidence = 0
		}
	}

	avail := float64(e.Device().Avail())
	secs := math.Inf(1)
	if growthBPS > 0 {
		secs = avail / growthBPS
	}
	fillAt := time.Time{}
	if !math.IsInf(secs, 1) {
		fillAt = e.Clock().Add(time.Duration(secs) * time.Second)
	}

	// Orphan-only growth from the same window.
	var orphanSlope float64
	if denom != 0 {
		var sumOY, sumOXY float64
		for _, s := range recent {
			x := float64(s.Tick)
			y := float64(s.OrphanBytes)
			sumOY += y
			sumOXY += x * y
		}
		orphanSlope = (n*sumOXY - sumX*sumOY) / denom
	}

	return Forecast{
		RecentGrowthBPS: growthBPS,
		OrphanGrowthBPS: orphanSlope / sim.TickSeconds,
		SecondsToFill:   secs,
		FillAt:          fillAt,
		Confidence:      confidence,
		Alert:           !math.IsInf(secs, 1) && secs <= AlertHorizonSeconds,
	}
}

// FormatETA renders the fill time as a Go duration string.
func (f Forecast) FormatETA() string {
	if math.IsInf(f.SecondsToFill, 1) {
		return "never (no growth)"
	}
	return (time.Duration(f.SecondsToFill) * time.Second).String()
}
