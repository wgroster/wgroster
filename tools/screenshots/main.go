// Command screenshots drives a headless Chrome to capture the UI for the README.
//
//	go run . -url http://127.0.0.1:8123 -out ../../docs/screenshots
//
// Usually invoked via scripts/screenshots.sh (which seeds a fake DB and runs
// the server). Requires Google Chrome / Chromium installed.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// jpegQuality matches what the README screenshots have always used. The files
// keep their historical .png names; browsers and GitHub sniff the content.
const jpegQuality = 95

// perShot bounds one capture, so a page that never settles fails on its own
// instead of eating the time of every capture after it.
const perShot = 30 * time.Second

func main() {
	url := flag.String("url", "http://127.0.0.1:8123", "base URL of a running wgroster")
	out := flag.String("out", "docs/screenshots", "output directory for the screenshots")
	flag.Parse()

	if err := os.MkdirAll(*out, 0o755); err != nil { //nolint:gosec // docs/screenshots is part of the repo, world-readable by design
		log.Fatal(err)
	}

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.WindowSize(1280, 900),
	)
	alloc, cancelAlloc := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancelAlloc()
	// No timeout on this context: the first call on it starts the browser,
	// which lives as long as that call's context. Each capture below derives
	// its own deadline instead.
	ctx, cancelCtx := chromedp.NewContext(alloc)
	defer cancelCtx()

	// Pin the light theme: the UI follows prefers-color-scheme, which headless
	// Chrome inherits from the host OS, so a dark desktop would otherwise turn
	// every README screenshot dark. status-dark.png opts in explicitly below.
	if _, err := chromedp.Call(ctx, emulation.SetEmulatedMedia, emulation.SetEmulatedMediaParams{
		Features: []*emulation.MediaFeature{{Name: "prefers-color-scheme", Value: "light"}},
	}); err != nil {
		log.Fatalf("emulate light theme: %v", err)
	}

	run := func(name string, shot chromedp.Action[[]byte], steps ...chromedp.Action[chromedp.Void]) {
		sctx, cancel := context.WithTimeout(ctx, perShot)
		defer cancel()
		if err := chromedp.Do(sctx, steps...); err != nil {
			log.Fatalf("%s: %v", name, err)
		}
		buf, err := chromedp.Run(sctx, shot)
		if err != nil {
			log.Fatalf("%s: screenshot: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(*out, name), buf, 0o644); err != nil { //nolint:gosec // README images, world-readable by design
			log.Fatal(err)
		}
		log.Printf("wrote %s (%d KiB)", name, len(buf)/1024)
	}
	// Most pages: the whole scrollable page.
	save := func(name string, steps ...chromedp.Action[chromedp.Void]) {
		run(name, chromedp.FullScreenshot(jpegQuality), steps...)
	}

	// Login page (before authenticating).
	save("login.png",
		chromedp.Navigate(*url+"/login"),
		chromedp.WaitVisible(chromedp.CSS(`input[name="uid"]`)),
		chromedp.Sleep(300*time.Millisecond),
	)

	// Authenticate.
	{
		lctx, cancel := context.WithTimeout(ctx, perShot)
		err := chromedp.Do(lctx,
			chromedp.Navigate(*url+"/login"),
			chromedp.WaitVisible(chromedp.CSS(`input[name="uid"]`)),
			chromedp.SendKeys(chromedp.CSS(`input[name="uid"]`), "admin"),
			chromedp.SendKeys(chromedp.CSS(`input[name="password"]`), "admin"),
			chromedp.Submit(chromedp.CSS(`input[name="password"]`)),
			chromedp.WaitVisible(chromedp.CSS(`nav`)),
		)
		cancel()
		if err != nil {
			log.Fatalf("login: %v", err)
		}
	}

	save("dashboard.png",
		chromedp.Navigate(*url+"/"), chromedp.WaitVisible(chromedp.CSS(`h1`)), chromedp.Sleep(400*time.Millisecond))
	save("machines.png",
		chromedp.Navigate(*url+"/admin/machines"), chromedp.WaitVisible(chromedp.CSS(`section.m-group`)), chromedp.Sleep(400*time.Millisecond))
	save("endpoints.png",
		chromedp.Navigate(*url+"/admin/endpoints"), chromedp.WaitVisible(chromedp.CSS(`.e-item`)), chromedp.Sleep(400*time.Millisecond))
	save("status.png",
		chromedp.Navigate(*url+"/admin/status"), chromedp.WaitVisible(chromedp.CSS(`tr[hx-get]`)), chromedp.Sleep(700*time.Millisecond))
	save("audit.png",
		chromedp.Navigate(*url+"/admin/audit"), chromedp.WaitVisible(chromedp.CSS(`table`)), chromedp.Sleep(300*time.Millisecond))

	// Peer detail drawer (open the rich peer "macbook-pro"). Viewport only: the
	// drawer is a modal <dialog> as tall as the window, so a full-page capture
	// would show its backdrop stopping halfway down the page.
	run("status-drawer.png", viewportScreenshot(jpegQuality),
		chromedp.Navigate(*url+"/admin/status"),
		chromedp.WaitVisible(chromedp.CSS(`tr[hx-get]`)),
		// The rows are visible as soon as htmx swaps the table in, but htmx
		// binds their hx-get only after its settle delay. A click in between
		// opens the <dialog> (app.js) without loading it, and the wait below
		// then never ends. A human cannot click that fast; a script can.
		chromedp.Sleep(700*time.Millisecond),
		chromedp.Click(`//tr[contains(., "macbook-pro")]`), // plain string: a DOM search, XPath here
		chromedp.WaitVisible(chromedp.CSS(`#peer-drawer-body h4`)),
		chromedp.Sleep(900*time.Millisecond),
	)

	// Dark theme (status).
	save("status-dark.png",
		chromedp.Navigate(*url+"/"),
		discard(chromedp.Evaluate[any](`localStorage.setItem('wg-theme','dark')`)),
		chromedp.Navigate(*url+"/admin/status"),
		chromedp.WaitVisible(chromedp.CSS(`tr[hx-get]`)),
		chromedp.Sleep(700*time.Millisecond),
	)
}

// viewportScreenshot captures what the window shows, as a JPEG of the given
// quality (chromedp.CaptureScreenshot is PNG only, FullScreenshot the whole page).
func viewportScreenshot(quality int64) chromedp.Action[[]byte] {
	return func(ctx context.Context, t *chromedp.Target) ([]byte, error) {
		r, err := cdp.Call(ctx, t, page.CaptureScreenshot, page.CaptureScreenshotParams{
			Format:      page.CaptureScreenshotFormatJpeg,
			Quality:     &quality,
			FromSurface: ptr(true),
		})
		if err != nil {
			return nil, err
		}
		return r.Data, nil
	}
}

// discard turns an action that yields a value into a step for chromedp.Do.
func discard[T any](a chromedp.Action[T]) chromedp.Action[chromedp.Void] {
	return chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		_, err := a(ctx, t)
		return err
	})
}

func ptr[T any](v T) *T { return &v }
