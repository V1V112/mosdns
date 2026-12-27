package coremain

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/IrineSistiana/mosdns/v5/pkg/ecs"
	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
)

const upstreamOverridesFilename = "upstream_overrides.json"

// UpstreamOverrideConfig 定义 UI/API 交互的完整数据结构
type UpstreamOverrideConfig struct {
	Tag      string `json:"tag"`      // 上游名称 (Upstream Name)
	Enabled  bool   `json:"enabled"`  // 是否启用
	Protocol string `json:"protocol"` // UI类型: aliapi, udp, tcp, dot, doh...

	// 通用字段
	Addr                 string `json:"addr,omitempty"`
	DialAddr             string `json:"dial_addr,omitempty"`
	IdleTimeout          int    `json:"idle_timeout,omitempty"`
	UpstreamQueryTimeout int    `json:"upstream_query_timeout,omitempty"`

	// DNS (DoT/DoH/TCP/UDP) 专用
	EnablePipeline     bool      `json:"enable_pipeline,omitempty"`
	EnableHTTP3        bool      `json:"enable_http3,omitempty"`
	InsecureSkipVerify bool      `json:"insecure_skip_verify,omitempty"`
	Socks5             string    `json:"socks5,omitempty"`
	SoMark             int       `json:"so_mark,omitempty"`
	BindToDevice       string    `json:"bind_to_device,omitempty"`
	Bootstrap          string    `json:"bootstrap,omitempty"`
	BootstrapVer       int       `json:"bootstrap_version,omitempty"`
	ECS                *ecs.Args `json:"ecs"`
	ecsSpecified       bool

	// AliAPI 专用
	AccountID       string `json:"account_id,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	AccessKeySecret string `json:"access_key_secret,omitempty"`
	ServerAddr      string `json:"server_addr,omitempty"`
	EcsClientIP     string `json:"ecs_client_ip,omitempty"`
	EcsClientMask   uint8  `json:"ecs_client_mask,omitempty"`
}

// UnmarshalJSON distinguishes an old override missing ecs from an explicit null.
func (u *UpstreamOverrideConfig) UnmarshalJSON(data []byte) error {
	type config UpstreamOverrideConfig
	var wire struct {
		config
		ECS json.RawMessage `json:"ecs"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return err
	}
	*u = UpstreamOverrideConfig(wire.config)
	u.ecsSpecified = wire.ECS != nil
	if u.ecsSpecified {
		return json.Unmarshal(wire.ECS, &u.ECS)
	}
	return nil
}

// MarshalJSON preserves the distinction between an old missing field and a
// user's explicit request to disable ECS.
func (u UpstreamOverrideConfig) MarshalJSON() ([]byte, error) {
	type config UpstreamOverrideConfig
	var raw json.RawMessage
	if u.ECS != nil || u.ecsSpecified {
		raw, _ = json.Marshal(u.ECS)
	}
	return json.Marshal(struct {
		config
		ECS json.RawMessage `json:"ecs,omitempty"`
	}{config(u), raw})
}

// inheritUpstreamECS migrates old UI overrides without changing their other fields.
func inheritUpstreamECS(entries, defaults []UpstreamOverrideConfig) []UpstreamOverrideConfig {
	result := append([]UpstreamOverrideConfig(nil), entries...)
	for i := range result {
		u := &result[i]
		if u.ecsSpecified || u.ECS != nil || u.Protocol == "aliapi" {
			continue
		}
		var match, addressMatch *UpstreamOverrideConfig
		ambiguousAddress := false
		for j := range defaults {
			def := &defaults[j]
			if u.Tag != "" && u.Tag == def.Tag {
				match = def
				break
			}
			if u.Addr != "" && u.Addr == def.Addr {
				ambiguousAddress = ambiguousAddress || addressMatch != nil
				addressMatch = def
			}
		}
		// Old YAML upstreams can be untagged and acquire a tag when edited
		// in the UI. Match a unique address in that case.
		if match == nil && !ambiguousAddress {
			match = addressMatch
		}
		if match != nil {
			u.ECS = match.ECS
			u.ecsSpecified = match.ecsSpecified
		}
	}
	return result
}

// GlobalUpstreamOverrides 映射关系: 插件Tag -> 上游配置列表
type GlobalUpstreamOverrides map[string][]UpstreamOverrideConfig

var (
	upstreamOverridesLock sync.RWMutex
	upstreamOverrides     GlobalUpstreamOverrides
	upstreamDefaults      = make(GlobalUpstreamOverrides)
	upstreamPluginTypes   = make(map[string]string)
)

// RegisterUpstreamDefaults publishes a loaded upstream plugin's effective
// YAML defaults. Saved UI overrides remain authoritative on the next restart.
func RegisterUpstreamDefaults(pluginTag, pluginType string, upstreams []UpstreamOverrideConfig) {
	upstreamOverridesLock.Lock()
	defer upstreamOverridesLock.Unlock()
	upstreamPluginTypes[pluginTag] = pluginType
	upstreamDefaults[pluginTag] = upstreams
}

// RegisterUpstreamAPI 注册路由
func RegisterUpstreamAPI(router *chi.Mux) {
	router.Route("/api/v1/upstream", func(r chi.Router) {
		r.Get("/tags", handleGetAliAPITags)
		r.Get("/config", handleGetUpstreamConfig)
		r.Get("/status", handleGetUpstreamStatus)
		r.Post("/config", handleSetUpstreamConfig)
	})
}

func handleGetUpstreamStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(struct {
		Items []UpstreamRuntimeStatus `json:"items"`
	}{Items: GetUpstreamRuntimeStatuses()})
}

// GetUpstreamOverrides 供 aliapi 插件初始化调用
func GetUpstreamOverrides(pluginTag string) []UpstreamOverrideConfig {
	upstreamOverridesLock.RLock()
	defer upstreamOverridesLock.RUnlock()

	if upstreamOverrides == nil {
		// 释放读锁，获取写锁加载 (简化处理)
		upstreamOverridesLock.RUnlock()
		_ = loadUpstreamOverrides()
		upstreamOverridesLock.RLock()
	}

	entries, ok := upstreamOverrides[pluginTag]
	if !ok || len(entries) == 0 {
		return nil
	}
	return inheritUpstreamECS(entries, upstreamDefaults[pluginTag])
}

// loadUpstreamOverrides 内部加载函数
func loadUpstreamOverrides() error {
	upstreamOverridesLock.Lock()
	defer upstreamOverridesLock.Unlock()
	if upstreamOverrides != nil {
		return nil
	}

	dir := MainConfigBaseDir
	if dir == "" {
		dir = "."
	}
	// 获取绝对路径用于 Debug
	absDir, _ := filepath.Abs(dir)
	path := filepath.Join(dir, upstreamOverridesFilename)

	mlog.L().Info("[Debug UpstreamAPI] Loading overrides",
		zap.String("MainConfigBaseDir", dir),
		zap.String("AbsoluteDir", absDir),
		zap.String("File", path))

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			mlog.L().Info("[Debug UpstreamAPI] File not found, creating new map", zap.String("path", path))
			upstreamOverrides = make(GlobalUpstreamOverrides)
			return nil
		}
		mlog.L().Error("[Debug UpstreamAPI] Failed to read file", zap.Error(err))
		return err
	}

	var cfg GlobalUpstreamOverrides
	if err := json.Unmarshal(data, &cfg); err != nil {
		mlog.L().Error("[Debug UpstreamAPI] JSON parse error", zap.Error(err))
		return err
	}

	// Count items for debug
	count := 0
	for _, v := range cfg {
		count += len(v)
	}
	mlog.L().Info("[Debug UpstreamAPI] Loaded success", zap.Int("groups", len(cfg)), zap.Int("total_items", count))

	upstreamOverrides = cfg
	return nil
}

// saveUpstreamOverrides 内部保存函数
func saveUpstreamOverrides() error {
	dir := MainConfigBaseDir
	if dir == "" {
		dir = "."
	}

	// 确保配置目录存在
	if dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			mlog.L().Error("[Debug UpstreamAPI] Failed to mkdir", zap.String("dir", dir), zap.Error(err))
			return err
		}
	}

	path := filepath.Join(dir, upstreamOverridesFilename)
	absPath, _ := filepath.Abs(path)

	for tag, entries := range upstreamOverrides {
		if defaults, ok := upstreamDefaults[tag]; ok {
			upstreamOverrides[tag] = inheritUpstreamECS(entries, defaults)
		}
	}
	data, err := json.MarshalIndent(upstreamOverrides, "", "  ")
	if err != nil {
		mlog.L().Error("[Debug UpstreamAPI] JSON marshal failed", zap.Error(err))
		return err
	}

	mlog.L().Info("[Debug UpstreamAPI] Writing to file",
		zap.String("path", path),
		zap.String("abs_path", absPath),
		zap.Int("bytes", len(data)))

	err = os.WriteFile(path, data, 0644)
	if err != nil {
		mlog.L().Error("[Debug UpstreamAPI] WriteFile FAILED", zap.Error(err))
	} else {
		mlog.L().Info("[Debug UpstreamAPI] WriteFile SUCCESS")
	}
	return err
}

// handleGetAliAPITags 获取扫描到的插件 Tag
func handleGetAliAPITags(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	upstreamOverridesLock.RLock()
	tags := make([]string, 0, len(upstreamPluginTypes))
	for tag := range upstreamPluginTypes {
		tags = append(tags, tag)
	}
	sort.Strings(tags)
	upstreamOverridesLock.RUnlock()
	// DEBUG
	mlog.L().Info("[Debug UpstreamAPI] API Request: Get Tags", zap.Strings("returning", tags))
	json.NewEncoder(w).Encode(tags)
}

// handleGetUpstreamConfig 获取当前所有配置
func handleGetUpstreamConfig(w http.ResponseWriter, r *http.Request) {
	upstreamOverridesLock.RLock()
	if upstreamOverrides == nil {
		upstreamOverridesLock.RUnlock()
		_ = loadUpstreamOverrides()
		upstreamOverridesLock.RLock()
	}
	defer upstreamOverridesLock.RUnlock()

	safeData := make(GlobalUpstreamOverrides, len(upstreamDefaults)+len(upstreamOverrides))
	for tag, entries := range upstreamDefaults {
		safeData[tag] = entries
	}
	for tag, entries := range upstreamOverrides {
		safeData[tag] = inheritUpstreamECS(entries, upstreamDefaults[tag])
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(safeData)
}

// handleSetUpstreamConfig 核心保存逻辑
func handleSetUpstreamConfig(w http.ResponseWriter, r *http.Request) {
	mlog.L().Info("[Debug UpstreamAPI] API Request: Set Config Received") // DEBUG

	var payload struct {
		PluginTag string                   `json:"plugin_tag"`
		Upstreams []UpstreamOverrideConfig `json:"upstreams"`
	}

	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		mlog.L().Error("[Debug UpstreamAPI] Invalid request body", zap.Error(err))
		http.Error(w, `{"error": "Invalid request body"}`, http.StatusBadRequest)
		return
	}

	// DEBUG: 打印接收到的数据
	mlog.L().Info("[Debug UpstreamAPI] Payload decoded",
		zap.String("plugin_tag", payload.PluginTag),
		zap.Int("items_count", len(payload.Upstreams)))

	if payload.PluginTag == "" {
		http.Error(w, `{"error": "plugin_tag is required"}`, http.StatusBadRequest)
		return
	}

	for i, u := range payload.Upstreams {
		if u.Tag == "" {
			msg := fmt.Sprintf(`{"error": "Item #%d: tag (name) is required"}`, i+1)
			http.Error(w, msg, http.StatusBadRequest)
			return
		}

		if u.ECS != nil {
			if _, err := ecs.NewHandler(*u.ECS); err != nil {
				http.Error(w, fmt.Sprintf("Item #%d: invalid ECS: %v", i+1, err), http.StatusBadRequest)
				return
			}
		}
		if !u.Enabled {
			continue
		}

		if u.Protocol == "aliapi" {
			if u.AccountID == "" || u.AccessKeyID == "" || u.AccessKeySecret == "" {
				msg := fmt.Sprintf(`{"error": "Item #%d (%s): AliAPI requires account_id, access_key_id, and access_key_secret"}`, i+1, u.Tag)
				http.Error(w, msg, http.StatusBadRequest)
				return
			}
		} else {
			if u.Addr == "" {
				msg := fmt.Sprintf(`{"error": "Item #%d (%s): addr is required for DNS types"}`, i+1, u.Tag)
				http.Error(w, msg, http.StatusBadRequest)
				return
			}
		}
	}

	// Load before taking the write lock (loadUpstreamOverrides locks itself).
	upstreamOverridesLock.RLock()
	needsLoad := upstreamOverrides == nil
	upstreamOverridesLock.RUnlock()
	if needsLoad {
		_ = loadUpstreamOverrides()
	}
	upstreamOverridesLock.Lock()
	defer upstreamOverridesLock.Unlock()

	if upstreamOverrides == nil {
		upstreamOverrides = make(GlobalUpstreamOverrides)
	}

	defaults := upstreamDefaults[payload.PluginTag]
	previous := inheritUpstreamECS(upstreamOverrides[payload.PluginTag], defaults)
	entries := inheritUpstreamECS(payload.Upstreams, previous)
	upstreamOverrides[payload.PluginTag] = inheritUpstreamECS(entries, defaults)

	if err := saveUpstreamOverrides(); err != nil {
		mlog.L().Error("[Debug UpstreamAPI] Save failed", zap.Error(err))
		http.Error(w, `{"error": "Failed to save config file"}`, http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"message": "Upstream configuration saved."}`)
}
