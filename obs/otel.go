// Copyright 2026 The tcp-pep-go Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package obs

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"tcp-pep-go/hf"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

const instrumentationName = "tcp-pep-go"

// OTelConfig configures OpenTelemetry OTLP/HTTP trace and metric export.
type OTelConfig struct {
	// ServiceName sets the OTel service.name resource attribute (default: "tcp-pep-go").
	ServiceName string
	// ServiceVersion sets the OTel service.version resource attribute.
	ServiceVersion string
	// Endpoint is the OTLP/HTTP collector host:port or full URL (e.g. "127.0.0.1:4318" or "https://otel.local:4318").
	// If empty, falls back to OTEL_EXPORTER_OTLP_ENDPOINT; if both are empty, OTLP export stays disabled
	// while in-process W3C trace context & trace_id log correlation still work cleanly.
	Endpoint string
	// Insecure uses plain HTTP instead of HTTPS when sending OTLP data (e.g. localhost collector).
	Insecure bool
	// ExportInterval sets the periodic OTel metric export interval (default: 15s).
	ExportInterval time.Duration
	// Headers specifies optional HTTP headers (e.g. Authorization) sent to the OTLP collector.
	Headers map[string]string
}

// PEPMetricsSnapshot holds aggregated, low-cardinality PEP and HF-IP metrics for OTel observable callbacks.
type PEPMetricsSnapshot struct {
	ActiveSessions int64
	TxBytesTotal   int64
	RxBytesTotal   int64
	TxPacketsTotal int64
	RxPacketsTotal int64
	RetransTotal   int64
	HF             *hf.MetricsSnapshot
	Link           *hf.LinkState
}

// Telemetry wraps OpenTelemetry TracerProvider, MeterProvider, and low-cardinality PEP/HTTP/Auth instruments.
type Telemetry struct {
	tracerProvider *sdktrace.TracerProvider
	meterProvider  *sdkmetric.MeterProvider
	tracer         trace.Tracer
	meter          metric.Meter
	otlpEnabled    bool
	startedAt      time.Time

	httpRequestsTotal   metric.Int64Counter
	httpRequestDuration metric.Float64Histogram
	authFailuresTotal   metric.Int64Counter
}

// InitOTel initializes OpenTelemetry tracing and metrics with W3C TraceContext propagation.
// When Endpoint (or OTEL_EXPORTER_OTLP_ENDPOINT) is configured, traces and metrics are exported over OTLP/HTTP.
func InitOTel(ctx context.Context, cfg OTelConfig) (*Telemetry, error) {
	if cfg.ServiceName == "" {
		cfg.ServiceName = instrumentationName
	}
	if cfg.ExportInterval <= 0 {
		cfg.ExportInterval = 15 * time.Second
	}

	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		endpoint = strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	}

	res, err := resource.New(ctx,
		resource.WithAttributes(
			semconv.ServiceName(cfg.ServiceName),
			semconv.ServiceVersion(cfg.ServiceVersion),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("create otel resource: %w", err)
	}

	var tpOpts []sdktrace.TracerProviderOption
	tpOpts = append(tpOpts, sdktrace.WithResource(res))

	var mpOpts []sdkmetric.Option
	mpOpts = append(mpOpts, sdkmetric.WithResource(res))

	otlpEnabled := endpoint != ""
	if otlpEnabled {
		hostPort, insecure, parseErr := normalizeOTLPEndpoint(endpoint, cfg.Insecure)
		if parseErr != nil {
			return nil, fmt.Errorf("invalid OTLP endpoint %q: %w", endpoint, parseErr)
		}

		traceOpts := []otlptracehttp.Option{otlptracehttp.WithEndpoint(hostPort)}
		metricOpts := []otlpmetrichttp.Option{otlpmetrichttp.WithEndpoint(hostPort)}
		if insecure {
			traceOpts = append(traceOpts, otlptracehttp.WithInsecure())
			metricOpts = append(metricOpts, otlpmetrichttp.WithInsecure())
		}
		if len(cfg.Headers) > 0 {
			traceOpts = append(traceOpts, otlptracehttp.WithHeaders(cfg.Headers))
			metricOpts = append(metricOpts, otlpmetrichttp.WithHeaders(cfg.Headers))
		}

		traceExp, err := otlptracehttp.New(ctx, traceOpts...)
		if err != nil {
			return nil, fmt.Errorf("init OTLP trace exporter: %w", err)
		}
		tpOpts = append(tpOpts, sdktrace.WithBatcher(traceExp))

		metricExp, err := otlpmetrichttp.New(ctx, metricOpts...)
		if err != nil {
			return nil, fmt.Errorf("init OTLP metric exporter: %w", err)
		}
		reader := sdkmetric.NewPeriodicReader(metricExp, sdkmetric.WithInterval(cfg.ExportInterval))
		mpOpts = append(mpOpts, sdkmetric.WithReader(reader))
	}

	tp := sdktrace.NewTracerProvider(tpOpts...)
	mp := sdkmetric.NewMeterProvider(mpOpts...)

	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	meter := mp.Meter(instrumentationName)

	httpReqs, err := meter.Int64Counter(
		"tcp_pep.http.requests",
		metric.WithDescription("Total monitoring HTTP requests by method, route, and status code"),
	)
	if err != nil {
		return nil, err
	}

	httpDur, err := meter.Float64Histogram(
		"tcp_pep.http.request.duration",
		metric.WithUnit("s"),
		metric.WithDescription("Monitoring HTTP request duration in seconds"),
		metric.WithExplicitBucketBoundaries(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
	)
	if err != nil {
		return nil, err
	}

	authFails, err := meter.Int64Counter(
		"tcp_pep.auth.failures",
		metric.WithDescription("Total monitoring authentication and authorization failures"),
	)
	if err != nil {
		return nil, err
	}

	return &Telemetry{
		tracerProvider:      tp,
		meterProvider:       mp,
		tracer:              tp.Tracer(instrumentationName),
		meter:               meter,
		otlpEnabled:         otlpEnabled,
		startedAt:           time.Now(),
		httpRequestsTotal:   httpReqs,
		httpRequestDuration: httpDur,
		authFailuresTotal:   authFails,
	}, nil
}

// OTLPEnabled reports whether an OTLP/HTTP collector endpoint is configured.
func (t *Telemetry) OTLPEnabled() bool {
	return t != nil && t.otlpEnabled
}

// UptimeSeconds returns elapsed seconds since Telemetry initialization.
func (t *Telemetry) UptimeSeconds() float64 {
	if t == nil {
		return 0
	}
	return time.Since(t.startedAt).Seconds()
}

// StartHTTPSpan extracts incoming W3C traceparent headers and starts a server span for an HTTP route.
func (t *Telemetry) StartHTTPSpan(r *http.Request, route string) (context.Context, trace.Span) {
	ctx := otel.GetTextMapPropagator().Extract(r.Context(), propagation.HeaderCarrier(r.Header))
	if t == nil || t.tracer == nil {
		return ctx, trace.SpanFromContext(ctx)
	}
	return t.tracer.Start(ctx, "http "+r.Method+" "+route,
		trace.WithSpanKind(trace.SpanKindServer),
		trace.WithAttributes(
			attribute.String("http.request.method", r.Method),
			attribute.String("http.route", route),
		),
	)
}

// RecordHTTPRequest records low-cardinality RED metrics for a completed monitoring HTTP request.
func (t *Telemetry) RecordHTTPRequest(ctx context.Context, method, route string, statusCode int, dur time.Duration) {
	if t == nil {
		return
	}
	t.httpRequestsTotal.Add(ctx, 1, metric.WithAttributes(
		attribute.String("http.request.method", method),
		attribute.String("http.route", route),
		attribute.Int("http.response.status_code", statusCode),
	))
	t.httpRequestDuration.Record(ctx, dur.Seconds(), metric.WithAttributes(
		attribute.String("http.request.method", method),
		attribute.String("http.route", route),
	))
}

// RecordAuthFailure increments the authentication/authorization failure OTel counter.
func (t *Telemetry) RecordAuthFailure(ctx context.Context, component, reason string) {
	if t == nil {
		return
	}
	t.authFailuresTotal.Add(ctx, 1, metric.WithAttributes(
		attribute.String("component", component),
		attribute.String("reason", reason),
	))
}

// RegisterPEPObservables binds live PEP, HF-IP, and Go runtime metrics to OpenTelemetry observable instruments.
func (t *Telemetry) RegisterPEPObservables(collect func() PEPMetricsSnapshot) error {
	if t == nil || t.meter == nil || collect == nil {
		return nil
	}

	activeSess, err := t.meter.Int64ObservableGauge("tcp_pep.sessions.active",
		metric.WithDescription("Current number of active proxied TCP sessions"))
	if err != nil {
		return err
	}
	txBytes, err := t.meter.Int64ObservableCounter("tcp_pep.sessions.tx_bytes", metric.WithUnit("By"))
	if err != nil {
		return err
	}
	rxBytes, err := t.meter.Int64ObservableCounter("tcp_pep.sessions.rx_bytes", metric.WithUnit("By"))
	if err != nil {
		return err
	}
	retrans, err := t.meter.Int64ObservableCounter("tcp_pep.sessions.retransmissions")
	if err != nil {
		return err
	}

	hfInBytes, err := t.meter.Int64ObservableCounter("tcp_pep.hf.input_bytes", metric.WithUnit("By"))
	if err != nil {
		return err
	}
	hfTxBytes, err := t.meter.Int64ObservableCounter("tcp_pep.hf.tx_bytes", metric.WithUnit("By"))
	if err != nil {
		return err
	}
	hfTxFrames, err := t.meter.Int64ObservableCounter("tcp_pep.hf.tx_frames")
	if err != nil {
		return err
	}
	hfReduction, err := t.meter.Float64ObservableGauge("tcp_pep.hf.bandwidth_reduction_ratio")
	if err != nil {
		return err
	}
	hfCoalesce, err := t.meter.Float64ObservableGauge("tcp_pep.hf.coalescing_ratio")
	if err != nil {
		return err
	}
	hfTTLDrops, err := t.meter.Int64ObservableCounter("tcp_pep.hf.ttl_dropped_packets")
	if err != nil {
		return err
	}
	hfOverflowDrops, err := t.meter.Int64ObservableCounter("tcp_pep.hf.overflow_dropped_packets")
	if err != nil {
		return err
	}
	hfPreemptions, err := t.meter.Int64ObservableCounter("tcp_pep.hf.preemptions")
	if err != nil {
		return err
	}
	hfARQTrans, err := t.meter.Int64ObservableCounter("tcp_pep.hf.arq_state_transitions")
	if err != nil {
		return err
	}
	hfALETrans, err := t.meter.Int64ObservableCounter("tcp_pep.hf.ale_state_transitions")
	if err != nil {
		return err
	}
	hfResyncReq, err := t.meter.Int64ObservableCounter("tcp_pep.hf.context_resync_requests")
	if err != nil {
		return err
	}
	hfCacheHits, err := t.meter.Int64ObservableCounter("tcp_pep.hf.cache_hits")
	if err != nil {
		return err
	}
	hfBufferBytes, err := t.meter.Int64ObservableGauge("tcp_pep.hf.buffer_bytes", metric.WithUnit("By"))
	if err != nil {
		return err
	}
	hfLinkBps, err := t.meter.Int64ObservableGauge("tcp_pep.hf.link_effective_bps", metric.WithUnit("bit/s"))
	if err != nil {
		return err
	}

	goGoroutines, err := t.meter.Int64ObservableGauge("tcp_pep.runtime.goroutines")
	if err != nil {
		return err
	}
	goMemAlloc, err := t.meter.Int64ObservableGauge("tcp_pep.runtime.mem_alloc_bytes", metric.WithUnit("By"))
	if err != nil {
		return err
	}

	_, err = t.meter.RegisterCallback(func(_ context.Context, o metric.Observer) error {
		snap := collect()
		o.ObserveInt64(activeSess, snap.ActiveSessions)
		o.ObserveInt64(txBytes, snap.TxBytesTotal)
		o.ObserveInt64(rxBytes, snap.RxBytesTotal)
		o.ObserveInt64(retrans, snap.RetransTotal)

		if snap.HF != nil {
			o.ObserveInt64(hfInBytes, clampInt64(snap.HF.InputBytes))
			o.ObserveInt64(hfTxBytes, clampInt64(snap.HF.HFTxBytes))
			o.ObserveInt64(hfTxFrames, clampInt64(snap.HF.HFTxFrames))
			o.ObserveFloat64(hfReduction, snap.HF.BandwidthReductionRatio)
			o.ObserveFloat64(hfCoalesce, snap.HF.CoalescingRatio)
			o.ObserveInt64(hfPreemptions, clampInt64(snap.HF.PreemptionCount))
			o.ObserveInt64(hfARQTrans, clampInt64(snap.HF.ARQStateTransitions))
			o.ObserveInt64(hfALETrans, clampInt64(snap.HF.ALEStateTransitions))
			o.ObserveInt64(hfResyncReq, clampInt64(snap.HF.ContextResyncRequests))
			o.ObserveInt64(hfCacheHits, clampInt64(snap.HF.CacheHits))
			o.ObserveInt64(hfBufferBytes, snap.HF.CurrentBufferBytes)

			for _, prio := range []string{"control", "position", "normal", "bulk"} {
				attr := metric.WithAttributes(attribute.String("priority", prio))
				o.ObserveInt64(hfTTLDrops, clampInt64(snap.HF.ClassTTLDrops[prio]), attr)
				o.ObserveInt64(hfOverflowDrops, clampInt64(snap.HF.ClassOverflowDrops[prio]), attr)
			}
		}
		if snap.Link != nil {
			o.ObserveInt64(hfLinkBps, int64(snap.Link.EffectiveBps))
		}

		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		o.ObserveInt64(goGoroutines, int64(runtime.NumGoroutine()))
		o.ObserveInt64(goMemAlloc, clampInt64(mem.Alloc))
		return nil
	}, activeSess, txBytes, rxBytes, retrans,
		hfInBytes, hfTxBytes, hfTxFrames, hfReduction, hfCoalesce,
		hfTTLDrops, hfOverflowDrops, hfPreemptions, hfARQTrans, hfALETrans,
		hfResyncReq, hfCacheHits, hfBufferBytes, hfLinkBps,
		goGoroutines, goMemAlloc)
	return err
}

// ForceFlush flushes all buffered traces and metrics immediately.
func (t *Telemetry) ForceFlush(ctx context.Context) error {
	if t == nil {
		return nil
	}
	var errs []error
	if t.tracerProvider != nil {
		if err := t.tracerProvider.ForceFlush(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if t.meterProvider != nil {
		if err := t.meterProvider.ForceFlush(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Shutdown flushes and shuts down OpenTelemetry providers cleanly.
func (t *Telemetry) Shutdown(ctx context.Context) error {
	if t == nil {
		return nil
	}
	var errs []error
	if t.tracerProvider != nil {
		if err := t.tracerProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if t.meterProvider != nil {
		if err := t.meterProvider.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func normalizeOTLPEndpoint(raw string, insecureFlag bool) (string, bool, error) {
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", false, err
		}
		if u.Host == "" {
			return "", false, fmt.Errorf("missing host in endpoint URL %q", raw)
		}
		insecure := insecureFlag || strings.EqualFold(u.Scheme, "http")
		return u.Host, insecure, nil
	}
	return raw, insecureFlag, nil
}

func clampInt64(v uint64) int64 {
	const maxI64 = uint64(1<<63 - 1)
	if v > maxI64 {
		return int64(maxI64)
	}
	// #nosec G115 -- clamped to math.MaxInt64 above
	return int64(v)
}
