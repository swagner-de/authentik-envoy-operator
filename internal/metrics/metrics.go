package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
	"sigs.k8s.io/controller-runtime/pkg/metrics"
)

// Shared metric label names.
const (
	labelName      = "name"
	labelNamespace = "namespace"
)

var (
	ReconcileDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "oidcapplication_reconcile_duration_seconds",
			Help:    "Time spent reconciling OIDCApplication resources",
			Buckets: prometheus.DefBuckets,
		},
		[]string{labelName, labelNamespace},
	)

	ReconcileErrors = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "oidcapplication_reconcile_errors_total",
			Help: "Total reconciliation errors by error type",
		},
		[]string{labelName, labelNamespace, "error_type"},
	)

	PolicyStatus = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "oidcapplication_status",
			Help: "Current status of OIDCApplication resources (1=Ready, 0=NotReady)",
		},
		[]string{labelName, labelNamespace},
	)

	AuthentikAPIRequests = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "authentik_api_requests_total",
			Help: "Total Authentik API requests by endpoint and status code",
		},
		[]string{"method", "endpoint", "status"},
	)

	AuthentikAPILatency = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "authentik_api_request_duration_seconds",
			Help:    "Authentik API request latency",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"method", "endpoint"},
	)

	ProviderConnected = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "authentikprovider_connected",
			Help: "Connection status of AuthentikProvider resources (1=connected, 0=disconnected)",
		},
		[]string{labelName},
	)
)

func init() {
	metrics.Registry.MustRegister(
		ReconcileDuration,
		ReconcileErrors,
		PolicyStatus,
		AuthentikAPIRequests,
		AuthentikAPILatency,
		ProviderConnected,
	)
}
