package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type AdmissionReview struct {
	Request struct {
		UID       string `json:"uid"`
		Operation string `json:"operation"`
		Kind struct {
			Kind string `json:"kind"`
		} `json:"kind"`
		UserInfo struct {
			Username string `json:"username"`
		} `json:"userInfo"`
	} `json:"request"`
}

type AdmissionResponse struct {
	UID     string `json:"uid"`
	Allowed bool   `json:"allowed"`
}

type AdmissionReviewResponse struct {
	Response AdmissionResponse `json:"response"`
}

type RiskyUsersResponse struct {
	Value []struct {
		UserPrincipalName string `json:"userPrincipalName"`
		RiskLevel         string `json:"riskLevel"`
	} `json:"value"`
}

type LogEvent struct {
	Time      string `json:"time"`
	User      string `json:"user"`
	Risk      string `json:"risk"`
	Score     int    `json:"score"`
	Action    string `json:"action"`
	Resource  string `json:"resource"`
	Operation string `json:"operation"`
}

//
// 📊 PROMETHEUS METRICS
//

var decisionCounter = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "admission_decisions_total",
		Help: "Total decisions",
	},
	[]string{"action", "user"},
)

var denyCounter = prometheus.NewCounter(
	prometheus.CounterOpts{
		Name: "admission_denied_total",
		Help: "Total denied requests",
	},
)

var requestDuration = prometheus.NewHistogram(
	prometheus.HistogramOpts{
		Name:    "admission_request_duration_seconds",
		Help:    "Request duration",
		Buckets: prometheus.DefBuckets,
	},
)

//
// 🧠 RISK DYNAMIQUE (Mémoire en RAM)
//
var userBehavior = make(map[string]int)
var mu sync.Mutex

//
// 🔄 NORMALISATION
//
func normalizeUser(user string) string {
	if len(user) > 12 && user[:12] == "system:node:" {
		return user[12:]
	}
	if user == "system:admin" {
		return "admin"
	}
	return user
}

//
// 🌐 GRAPH API
//
func getUserRiskFromGraph(user string) string {

	resp, err := http.Get("http://fake-graph:9090/riskyUsers")
	if err != nil {
		return "low"
	}
	defer resp.Body.Close()

	var data RiskyUsersResponse
	json.NewDecoder(resp.Body).Decode(&data)

	target := user + "@tfc.local"

	for _, u := range data.Value {
		if u.UserPrincipalName == target {
			return u.RiskLevel
		}
	}
	return "low"
}

//
// 🧠 SCORE DYNAMIQUE
//
func calculateRiskScore(user, risk string) int {

	base := 10

	switch risk {
	case "high":
		base = 80
	case "medium":
		base = 50
	}

	// 🔥 comportement utilisateur
	mu.Lock()
	behavior := userBehavior[user]
	mu.Unlock()

	score := base + behavior

	return score
}

//
// 📊 LOG
//
func logEvent(user, risk string, score int, action, resource, operation string) {

	event := LogEvent{
		Time:      time.Now().Format(time.RFC3339),
		User:      user,
		Risk:      risk,
		Score:     score,
		Action:    action,
		Resource:  resource,
		Operation: operation,
	}

	data, _ := json.Marshal(event)
	fmt.Println(string(data))
}

//
// ⚡ RB
//
func createTemporaryRoleBinding(user string) string {

	name := fmt.Sprintf("temp-%s-%d", user, time.Now().Unix())

	cmd := exec.Command("kubectl", "create", "rolebinding", name,
		"--clusterrole=edit",
		"--user="+user,
		"--namespace=default",
	)

	cmd.CombinedOutput()

	return name
}

func deleteRoleBinding(name string) {
	exec.Command("kubectl", "delete", "rolebinding", name, "--namespace=default").Run()
}

//
// 🎯 DECISION ENGINE
//
func makeDecision(user, risk, operation, kind string) bool {

	score := calculateRiskScore(user, risk)

	action := "ALLOW"

	if score >= 80 {
		action = "DENY"
		denyCounter.Inc()

		mu.Lock()
		userBehavior[user] += 10 // 🔥 punition comportement
		mu.Unlock()
	}

	if score >= 50 && action != "DENY" {

		if kind == "Pod" && operation == "DELETE" {

			name := createTemporaryRoleBinding(user)

			go func() {
				time.Sleep(30 * time.Second)
				deleteRoleBinding(name)
			}()

			action = "JIT"
		}

		if kind == "Secret" {
			action = "DENY"
			denyCounter.Inc()
		}
	}

	logEvent(user, risk, score, action, kind, operation)
	decisionCounter.WithLabelValues(action, user).Inc()

	return action != "DENY"
}

//
// 🎯 HANDLER
//
func handler(w http.ResponseWriter, r *http.Request) {

	start := time.Now()

	var review AdmissionReview
	json.NewDecoder(r.Body).Decode(&review)

	user := normalizeUser(review.Request.UserInfo.Username)
	risk := getUserRiskFromGraph(user)

	allowed := makeDecision(user, risk, review.Request.Operation, review.Request.Kind.Kind)

	response := AdmissionReviewResponse{
		Response: AdmissionResponse{
			UID:     review.Request.UID,
			Allowed: allowed,
		},
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)

	requestDuration.Observe(time.Since(start).Seconds())
}

//
// 🚀 MAIN
//
func main() {

	prometheus.MustRegister(decisionCounter)
	prometheus.MustRegister(denyCounter)
	prometheus.MustRegister(requestDuration)

	http.HandleFunc("/validate", handler)
	http.Handle("/metrics", promhttp.Handler())

	fmt.Println("🚀 Webhook + Metrics + Dynamic Risk running on :8443")

	http.ListenAndServeTLS(":8443", "/certs/tls.crt", "/certs/tls.key", nil)
}
