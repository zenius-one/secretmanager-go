package secretmanager

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	openbao "github.com/openbao/openbao/api/v2"
)

// fakeMounts answers sys/mounts like OpenBao. The first `callers` listings are held until all have arrived, so that every
// caller sees the path as free before any of them mounts it.
func fakeMounts(t *testing.T, callers int, existing map[string]string) *OpenBao {
	t.Helper()
	var (
		mu       sync.Mutex
		listings int
		arrived  = make(chan struct{})
		mounts   = map[string]string{}
	)
	for path, engine := range existing {
		mounts[path] = engine
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mu.Lock()
			listings++
			n := listings
			data := map[string]any{}
			if n > callers {
				for path, engine := range mounts {
					data[path] = map[string]any{"type": engine}
				}
			}
			if n == callers {
				close(arrived)
			}
			mu.Unlock()
			if n <= callers {
				<-arrived
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
			return
		}

		var input openbao.MountInput
		_ = json.NewDecoder(r.Body).Decode(&input)
		path := r.URL.Path[len("/v1/sys/mounts/"):] + "/"
		mu.Lock()
		defer mu.Unlock()
		if _, ok := mounts[path]; ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"path is already in use at " + path}})
			return
		}
		mounts[path] = input.Type
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	cfg := openbao.DefaultConfig()
	cfg.Address = srv.URL
	client, err := openbao.NewClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &OpenBao{client: client}
}

func TestSecretsEnableEngineSafeConcurrently(t *testing.T) {
	for name, enable := range map[string]func(*OpenBao, string) error{
		"transit": (*OpenBao).SecretsEnableTransitEngineSafe,
		"kv":      (*OpenBao).SecretsEnableKVEngineSafe,
	} {
		t.Run(name, func(t *testing.T) {
			const callers = 8
			c := fakeMounts(t, callers, nil)

			var wg sync.WaitGroup
			errs := make(chan error, callers)
			for range callers {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs <- enable(c, "regions/india/"+name)
				}()
			}
			wg.Wait()
			close(errs)

			for err := range errs {
				if err != nil {
					t.Errorf("enable: %v", err)
				}
			}
		})
	}
}

// A path taken by another kind of engine is still an error.
func TestSecretsEnableEngineSafeOtherEngine(t *testing.T) {
	// One caller, whose first listing does not show the mount, as if it appeared just after.
	c := fakeMounts(t, 1, map[string]string{"regions/india/transit/": "kv"})

	if err := c.SecretsEnableTransitEngineSafe("regions/india/transit"); err == nil {
		t.Fatal("want an error for a path holding a kv engine")
	}
}
