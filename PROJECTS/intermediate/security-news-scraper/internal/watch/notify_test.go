/*
©AngelaMos | 2026
notify_test.go

Tests for what the webhook receives, and for when a story counts as delivered

recordPosts keeps every message and answers with the given statuses. It decodes
them with the type that sends them, so a renamed field goes unnoticed here.

Tests:
  The payload has text, content, and items, and names a KEV story
  A long alert is split, and one huge story still fits into a message
  Only accepted messages are confirmed, and a redirect or a 500 is an error
  The text for Slack is escaped, and the others keep the title as it is
  Without a notable story nothing is sent

Connects to:
  notify.go - the code under test
*/

package watch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func sampleReport() Report {
	return Report{
		Notable: []NotableItem{
			{Title: "Critical bug in Foo", URL: "https://x/1", Score: 0.91, MaxCVSS: 9.8, IsKEV: true, CVEs: []string{"CVE-2026-1"}, Sources: 3},
			{Title: "Breach at Bar", URL: "https://x/2", Score: 0.62, Sources: 2},
		},
	}
}

func TestWebhookNotifierPostsPayload(t *testing.T) {
	got := make(chan webhookPayload, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("content-type = %q, want application/json", ct)
		}
		var p webhookPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode: %v", err)
		}
		got <- p
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := WebhookNotifier{URL: srv.URL, Client: srv.Client()}
	if err := n.Notify(context.Background(), sampleReport()); err != nil {
		t.Fatal(err)
	}

	p := <-got
	if len(p.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(p.Items))
	}
	if p.Items[0].Title != "Critical bug in Foo" || !p.Items[0].IsKEV {
		t.Errorf("first item wrong: %+v", p.Items[0])
	}
	if p.Text == "" || p.Content == "" {
		t.Error("text and content must both be set for Slack/Discord compatibility")
	}
	if !strings.Contains(p.Text, "[KEV]") {
		t.Errorf("summary should flag KEV items, got %q", p.Text)
	}
}

func recordPosts(t *testing.T, statuses ...int) (WebhookNotifier, *[]webhookPayload) {
	t.Helper()
	var posts []webhookPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p webhookPayload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode: %v", err)
		}
		posts = append(posts, p)
		if len(posts) <= len(statuses) {
			w.WriteHeader(statuses[len(posts)-1])
		}
	}))
	t.Cleanup(srv.Close)
	return WebhookNotifier{URL: srv.URL, Client: srv.Client()}, &posts
}

func longStories(n int) []NotableItem {
	items := make([]NotableItem, n)
	for i := range items {
		items[i] = NotableItem{Title: fmt.Sprintf("Story %02d %s", i, strings.Repeat("long headline ", 10)), URL: fmt.Sprintf("https://x/%02d", i), IsKEV: true}
	}
	return items
}

func titlesOf(items []NotableItem) string {
	var titles []string
	for _, item := range items {
		titles = append(titles, item.Title)
	}
	return strings.Join(titles, "|")
}

func TestLongAlertIsSplitIntoSeveralMessages(t *testing.T) {
	n, posts := recordPosts(t)
	stories := longStories(30)
	if err := n.Notify(context.Background(), Report{Notable: stories}); err != nil {
		t.Fatal(err)
	}
	var sent []NotableItem
	for i, p := range *posts {
		if len(p.Content) > discordContentLimit {
			t.Errorf("message %d has %d bytes of content, the limit is %d", i, len(p.Content), discordContentLimit)
		}
		if want := fmt.Sprintf("nadezhda: %d notable stories", len(p.Items)); !strings.HasPrefix(p.Content, want) {
			t.Errorf("message %d starts with %.40q, want %q", i, p.Content, want)
		}
		for _, item := range p.Items {
			if !strings.Contains(p.Content, item.Title) || !strings.Contains(p.Text, item.URL) {
				t.Errorf("message %d does not mention its story %q", i, item.Title)
			}
		}
		sent = append(sent, p.Items...)
	}
	if len(*posts) < 2 || titlesOf(sent) != titlesOf(stories) {
		t.Errorf("%d messages carried %q", len(*posts), titlesOf(sent))
	}
}

func TestOversizedStoryStillFitsOneMessage(t *testing.T) {
	n, posts := recordPosts(t)
	if err := n.Notify(context.Background(), Report{Notable: []NotableItem{{Title: strings.Repeat("脆弱性", 900), URL: "https://x/1"}}}); err != nil {
		t.Fatal(err)
	}
	if got := (*posts)[0].Content; len(got) > discordContentLimit || !utf8.ValidString(got) || !strings.Contains(got, "脆弱性") {
		t.Errorf("content has %d bytes: %.60q", len(got), got)
	}
}

func TestOnlyAcceptedMessagesAreConfirmed(t *testing.T) {
	n, posts := recordPosts(t, http.StatusOK, http.StatusServiceUnavailable)
	var confirmed []NotableItem
	n.Delivered = func(items []NotableItem) error {
		confirmed = append(confirmed, items...)
		return nil
	}
	if err := n.Notify(context.Background(), Report{Notable: longStories(30)}); err == nil {
		t.Error("the second message was refused and Notify returned nil")
	}
	if len(*posts) != 2 || titlesOf(confirmed) != titlesOf((*posts)[0].Items) {
		t.Errorf("%d messages were sent and %d stories confirmed, want the %d of the first message", len(*posts), len(confirmed), len((*posts)[0].Items))
	}
}

func TestSlackTextIsEscaped(t *testing.T) {
	n, posts := recordPosts(t)
	title := "Patch now <!channel> <https://evil.example|Reset your password> AT&T"
	if err := n.Notify(context.Background(), Report{Notable: []NotableItem{{Title: title, URL: "https://x/1?a=1&b=2"}}}); err != nil {
		t.Fatal(err)
	}
	p := (*posts)[0]
	want := "nadezhda: 1 notable story\n- Patch now &lt;!channel&gt; &lt;https://evil.example|Reset your password&gt; AT&amp;T (https://x/1?a=1&amp;b=2)"
	if p.Text != want {
		t.Errorf("text = %q, want %q", p.Text, want)
	}
	if !strings.Contains(p.Content, title) || p.Items[0].Title != title {
		t.Errorf("content %q and items %+v must keep the title as it is", p.Content, p.Items)
	}
}

func TestRedirectIsNotADelivery(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect} {
		followed := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hook" {
				http.Redirect(w, r, "/elsewhere", status)
				return
			}
			followed = true
		}))
		t.Cleanup(srv.Close)
		for name, client := range map[string]*http.Client{"default client": nil, "own client": srv.Client()} {
			err := WebhookNotifier{URL: srv.URL + "/hook", Client: client}.Notify(context.Background(), sampleReport())
			if err == nil || followed {
				t.Errorf("%d with the %s: err = %v, followed = %v", status, name, err, followed)
			}
		}
	}
}

func TestWebhookNotifierNoopWhenNothingNotable(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := WebhookNotifier{URL: srv.URL, Client: srv.Client()}
	if err := n.Notify(context.Background(), Report{NewArticles: 5}); err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Errorf("webhook was called %d times, want 0 when nothing is notable", hits)
	}
}

func TestWebhookNotifierErrorsOnBadStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	n := WebhookNotifier{URL: srv.URL, Client: srv.Client()}
	if err := n.Notify(context.Background(), sampleReport()); err == nil {
		t.Error("expected an error when the webhook returns 500")
	}
}
