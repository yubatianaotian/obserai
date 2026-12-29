package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"obserai-agent-go/internal/collector"
	"obserai-agent-go/internal/hub"
	"obserai-agent-go/internal/protocol"
)

func main() {
	healthcheck := flag.Bool("healthcheck", false, "检查最近一次上报心跳是否在 300 秒内")
	once := flag.Bool("once", false, "只采集一次并将 ObserAI Report JSON 输出到标准输出（用于灰度验证与排障）")
	observeNS := flag.String("observe-ns", "", "可选（配合 --once）：逗号分隔的观察命名空间列表，覆盖 local-policy.json")
	kubeconfig := flag.String("kubeconfig", "", "可选：本地调试使用的 kubeconfig 路径（集群内自动使用 InClusterConfig）")
	interval := flag.Duration("interval", 10*time.Second, "上报周期（默认 10s）")
	flag.Parse()

	statePath := envOr("STATE_PATH", "/state/state.json")
	if *healthcheck {
		if err := hub.Healthcheck(statePath); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	envID := envOr("ENVIRONMENT_ID", "prod-cluster")
	policyPath := envOr("LOCAL_POLICY_PATH", "/code/local-policy.json")
	// 注意：PROMETHEUS_URL 显式设为空字符串时表示启用 Kubelet 原生零侵入存储模式
	promURL, hasPromEnv := os.LookupEnv("PROMETHEUS_URL")
	if !hasPromEnv {
		promURL = "http://kube-prometheus-stack-prometheus.monitoring.svc.cluster.local:9090"
	}

	var ceiling protocol.LocalCeiling
	if *once && *observeNS != "" {
		for _, ns := range strings.Split(*observeNS, ",") {
			if s := strings.TrimSpace(ns); s != "" {
				ceiling.ObserveNamespaces = append(ceiling.ObserveNamespaces, s)
			}
		}
	} else {
		ceilingRaw, err := os.ReadFile(policyPath)
		if err != nil {
			fatalf("读取本地策略文件 %s 失败: %v", policyPath, err)
		}
		if err := json.Unmarshal(ceilingRaw, &ceiling); err != nil {
			fatalf("解析 local-policy.json 失败: %v", err)
		}
	}

	k8sCfg, err := buildK8sConfig(*kubeconfig)
	if err != nil {
		fatalf("初始化 Kubernetes 配置失败: %v", err)
	}
	clientset, err := kubernetes.NewForConfig(k8sCfg)
	if err != nil {
		fatalf("创建 Kubernetes Client 失败: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if *once {
		if !hasPromEnv {
			promURL = ""
		}
		col := collector.NewK8sCollector(clientset, envID, ceiling, promURL)
		col.Start(ctx)
		report, _ := col.Collect(ctx, 0, 0)
		enc := json.NewEncoder(os.Stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fatalf("序列化报告失败: %v", err)
		}
		return
	}

	hubURL := mustEnv("HUB_URL")
	agentToken := mustEnv("AGENT_TOKEN")
	clientCert := mustEnv("CLIENT_CERT")
	clientKey := mustEnv("CLIENT_KEY")
	caCert := envOr("HUB_CA_CERT", "/certs/server.crt")

	hubClient, err := hub.NewClient(hubURL, agentToken, envID, caCert, clientCert, clientKey)
	if err != nil {
		fatalf("初始化 mTLS Hub 客户端失败: %v", err)
	}

	col := collector.NewK8sCollector(clientset, envID, ceiling, promURL)
	col.Start(ctx)

	runner := hub.NewRunner(clientset, envID, col, hubClient, ceiling, statePath, *interval)
	runner.Run(ctx)
}

func buildK8sConfig(kubeconfig string) (*rest.Config, error) {
	if kubeconfig != "" {
		return clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	if cfg, err := rest.InClusterConfig(); err == nil {
		return cfg, nil
	}
	loadingRules := clientcmd.NewDefaultClientConfigLoadingRules()
	return clientcmd.NewNonInteractiveDeferredLoadingClientConfig(loadingRules, &clientcmd.ConfigOverrides{}).ClientConfig()
}

func envOr(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		fatalf("缺少必需环境变量: %s", key)
	}
	return v
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
