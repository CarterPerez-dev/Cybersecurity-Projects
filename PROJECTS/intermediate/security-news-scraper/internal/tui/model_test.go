/*
©AngelaMos | 2026
model_test.go

Tests for the terminal UI, driven by messages instead of a terminal

step sends one message to Update, and screen returns the drawn text without its
colors.

Tests:
  Loading ends in the list or the error page, and enter and esc change the page
  The cursor stops at both ends, and the visible rows follow it
  ? lists exactly the keys that do something
  The list of keys fits every terminal from 44x10 up
  Wide headlines and errors of several lines do not break the layout
  o opens the newest article, and only an http or https address
  i asks for ideas on the story page only, and shows them or the error

Connects to:
  model.go, view.go, list.go (tui), browser.go - the code under test
  format_test.go - has ptr
*/

package tui

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"

	"github.com/CarterPerez-dev/nadezhda/internal/ai"
	"github.com/CarterPerez-dev/nadezhda/internal/rank"
	"github.com/CarterPerez-dev/nadezhda/internal/store"
)

func testNow() time.Time { return time.Unix(1_720_000_000, 0) }

func runeKey(r rune) tea.KeyMsg { return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}} }

func sampleData() Data {
	now := testNow().Unix()
	c1 := store.DigestCluster{
		ClusterID: 1,
		Key:       "log4shell",
		Size:      2,
		FirstSeen: now - 3600,
		LastSeen:  now - 600,
		Articles: []store.DigestArticle{
			{ID: 1, SourceName: "krebs", SourceWeight: 1.0, Title: "Log4Shell RCE exploited in the wild", CanonicalURL: "https://krebsonsecurity.com/log4shell", PublishedAt: now - 600},
			{ID: 2, SourceName: "theregister", SourceWeight: 0.9, Title: "Log4j flaw under active attack", CanonicalURL: "https://theregister.com/log4j", PublishedAt: now - 3600},
		},
		CVEs: []store.DigestCVE{
			{ID: "CVE-2021-44228", CVSSScore: ptr(10.0), EPSS: ptr(0.97), IsKEV: true},
		},
	}
	c2 := store.DigestCluster{
		ClusterID: 2,
		Key:       "policy",
		Size:      1,
		FirstSeen: now - 7200,
		LastSeen:  now - 7200,
		Articles: []store.DigestArticle{
			{ID: 3, SourceName: "darkreading", SourceWeight: 0.7, Title: "New disclosure guidelines published", CanonicalURL: "https://darkreading.com/policy", PublishedAt: now - 7200},
		},
	}
	scored := []rank.Scored{{Cluster: c1, Score: 0.94}, {Cluster: c2, Score: 0.42}}
	detail := map[string]store.CVE{
		"CVE-2021-44228": {
			ID:           "CVE-2021-44228",
			Description:  "Apache Log4j2 JNDI features do not protect against attacker controlled LDAP endpoints.",
			CVSSScore:    ptr(10.0),
			CVSSVersion:  "3.1",
			CVSSSeverity: "CRITICAL",
			CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			CWE:          "CWE-502",
			IsKEV:        true,
			EPSS:         ptr(0.97),
		},
	}
	return Data{Scored: scored, CVEDetail: detail}
}

func toModel(t *testing.T, tm tea.Model) Model {
	t.Helper()
	m, ok := tm.(Model)
	if !ok {
		t.Fatalf("Update returned %T, want tui.Model", tm)
	}
	return m
}

func step(t *testing.T, m Model, msg tea.Msg) Model {
	t.Helper()
	tm, _ := m.Update(msg)
	return toModel(t, tm)
}

func loadedModel(t *testing.T) Model {
	t.Helper()
	return step(t, New(nil, nil, testNow()), dataMsg{sampleData()})
}

func TestInitialStateIsLoading(t *testing.T) {
	if m := New(nil, nil, testNow()); m.state != stateLoading {
		t.Fatalf("initial state = %v, want stateLoading", m.state)
	}
}

func TestDataMsgTransitionsToList(t *testing.T) {
	m := loadedModel(t)
	if m.state != stateList {
		t.Fatalf("state = %v, want stateList", m.state)
	}
	if len(m.scored) != 2 {
		t.Fatalf("len(scored) = %d, want 2", len(m.scored))
	}
}

func TestErrMsgTransitionsToError(t *testing.T) {
	m := step(t, New(nil, nil, testNow()), errMsg{errors.New("wire down")})
	if m.state != stateError {
		t.Fatalf("state = %v, want stateError", m.state)
	}
	if m.err == nil {
		t.Fatal("err = nil, want non-nil")
	}
}

func TestListNavigationClamps(t *testing.T) {
	m := loadedModel(t)
	m = step(t, m, runeKey('j'))
	if m.cursor != 1 {
		t.Fatalf("after down, cursor = %d, want 1", m.cursor)
	}
	m = step(t, m, runeKey('j'))
	if m.cursor != 1 {
		t.Fatalf("after down past end, cursor = %d, want 1", m.cursor)
	}
	m = step(t, m, runeKey('k'))
	if m.cursor != 0 {
		t.Fatalf("after up, cursor = %d, want 0", m.cursor)
	}
	m = step(t, m, runeKey('k'))
	if m.cursor != 0 {
		t.Fatalf("after up past start, cursor = %d, want 0", m.cursor)
	}
}

func TestListTopBottom(t *testing.T) {
	m := loadedModel(t)
	m = step(t, m, runeKey('G'))
	if m.cursor != 1 {
		t.Fatalf("after G, cursor = %d, want 1", m.cursor)
	}
	m = step(t, m, runeKey('g'))
	if m.cursor != 0 {
		t.Fatalf("after g, cursor = %d, want 0", m.cursor)
	}
}

func TestOpenAndBack(t *testing.T) {
	m := loadedModel(t)
	m = step(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.state != stateDetail {
		t.Fatalf("after enter, state = %v, want stateDetail", m.state)
	}
	m = step(t, m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.state != stateList {
		t.Fatalf("after esc, state = %v, want stateList", m.state)
	}
}

func TestQuitReturnsQuitCmd(t *testing.T) {
	m := loadedModel(t)
	_, cmd := m.Update(runeKey('q'))
	if cmd == nil {
		t.Fatal("quit returned nil cmd")
	}
	if reflect.TypeOf(cmd()) != reflect.TypeOf(tea.Quit()) {
		t.Fatalf("quit cmd yielded %T, want tea.QuitMsg", cmd())
	}
}

func TestWindowSizeSizesViewport(t *testing.T) {
	m := loadedModel(t)
	m = step(t, m, tea.WindowSizeMsg{Width: 120, Height: 40})
	if m.width != 120 || m.height != 40 {
		t.Fatalf("size = %dx%d, want 120x40", m.width, m.height)
	}
	if m.viewport.Width != 120 {
		t.Fatalf("viewport.Width = %d, want 120", m.viewport.Width)
	}
	const footer = 1
	if want := 40 - detailChrome - footer; m.viewport.Height != want {
		t.Fatalf("viewport.Height = %d, want %d", m.viewport.Height, want)
	}
}

func TestSpinnerTickIgnoredOutsideLoading(t *testing.T) {
	m := loadedModel(t)
	m = step(t, m, spinner.TickMsg{})
	if m.state != stateList {
		t.Fatalf("spinner tick changed state to %v, want stateList", m.state)
	}
}

func TestViewsRenderNonEmpty(t *testing.T) {
	loading := New(nil, nil, testNow())
	if strings.TrimSpace(loading.View()) == "" {
		t.Error("loading view is empty")
	}

	list := loadedModel(t)
	lv := list.View()
	if !strings.Contains(lv, "NADEZHDA") {
		t.Error("list view missing brand")
	}
	if !strings.Contains(lv, "Log4Shell") {
		t.Error("list view missing headline")
	}

	detail := step(t, list, tea.KeyMsg{Type: tea.KeyEnter})
	dv := detail.View()
	if !strings.Contains(dv, "CVE-2021-44228") {
		t.Error("detail view missing CVE id")
	}
	if !strings.Contains(dv, "CRITICAL") {
		t.Error("detail view missing severity label")
	}

	errv := step(t, New(nil, nil, testNow()), errMsg{errors.New("boom")})
	if strings.TrimSpace(errv.View()) == "" {
		t.Error("error view is empty")
	}
}

func TestEmptyStoreRendersHint(t *testing.T) {
	m := step(t, New(nil, nil, testNow()), dataMsg{Data{StorePath: "/data/nadezhda.db"}})
	if m.state != stateList {
		t.Fatalf("state = %v, want stateList", m.state)
	}
	for _, want := range []string{"scrape", "/data/nadezhda.db"} {
		if !strings.Contains(m.View(), want) {
			t.Errorf("empty list view does not mention %q", want)
		}
	}
}

func TestTooSmallTerminal(t *testing.T) {
	m := step(t, loadedModel(t), tea.WindowSizeMsg{Width: 20, Height: 5})
	if !strings.Contains(m.View(), "too small") {
		t.Error("tiny terminal did not render the too-small notice")
	}
}

func screen(m Model) string { return ansi.Strip(m.View()) }

func lineWith(text, part string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, part) {
			return strings.TrimRight(line, " ")
		}
	}
	return ""
}

func press(t *testing.T, b key.Binding) tea.KeyMsg {
	t.Helper()
	special := map[string]tea.KeyType{
		"up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
		"enter": tea.KeyEnter, "esc": tea.KeyEsc, "pgup": tea.KeyPgUp, "pgdown": tea.KeyPgDown,
	}
	name := b.Keys()[0]
	if kind, ok := special[name]; ok {
		return tea.KeyMsg{Type: kind}
	}
	if len(name) != 1 {
		t.Fatalf("no key message for %q", name)
	}
	return runeKey(rune(name[0]))
}

func bindingsOf(keyMaps ...any) []key.Binding {
	var all []key.Binding
	for _, m := range keyMaps {
		fields := reflect.ValueOf(m)
		for i := range fields.NumField() {
			all = append(all, fields.Field(i).Interface().(key.Binding))
		}
	}
	return all
}

func threeStories(t *testing.T) Model {
	t.Helper()
	data := sampleData()
	data.Scored = append(data.Scored, data.Scored[1])
	m := step(t, New(nil, nil, testNow()), dataMsg{data})
	m = step(t, m, tea.WindowSizeMsg{Width: 80, Height: 16})
	return step(t, m, runeKey('j'))
}

func TestQuestionMarkListsExactlyTheKeysThatWork(t *testing.T) {
	list := threeStories(t)
	detail := step(t, step(t, list, runeKey('k')), tea.KeyMsg{Type: tea.KeyEnter})
	detail = step(t, detail, tea.KeyMsg{Type: tea.KeyPgDown})
	for name, m := range map[string]Model{"list": list, "detail": detail} {
		if !strings.Contains(screen(m), "? keys") {
			t.Errorf("%s: the footer does not mention ?", name)
		}
		m = step(t, m, runeKey('?'))
		view := screen(m)
		for _, b := range bindingsOf(m.keys, m.viewport.KeyMap) {
			hint := b.Help().Key + " " + b.Help().Desc
			next, cmd := m.Update(press(t, b))
			works := cmd != nil || screen(toModel(t, next)) != view
			if listed := strings.Contains(view, hint); listed != works {
				t.Errorf("%s: %q is listed = %v, and pressing it does something = %v", name, hint, listed, works)
			}
		}
		if got := screen(step(t, m, runeKey('?'))); strings.Contains(got, "↑/k up") {
			t.Errorf("%s: a second ? does not fold the list again:\n%s", name, got)
		}
	}
}

func TestKeyListFitsEveryTerminal(t *testing.T) {
	for width := minRenderWidth; width <= 140; width += 4 {
		for _, height := range []int{minRenderHeight, 24} {
			list := step(t, threeStories(t), tea.WindowSizeMsg{Width: width, Height: height})
			detail := step(t, list, tea.KeyMsg{Type: tea.KeyEnter})
			for name, m := range map[string]Model{"list": step(t, list, runeKey('?')), "detail": step(t, detail, runeKey('?'))} {
				view := screen(m)
				if got := lipgloss.Height(view); got != height {
					t.Errorf("%s at %dx%d: the view has %d rows", name, width, height, got)
				}
				for _, hint := range []string{"↑/k up", "↓/j down", "o open", "q quit", "? keys", "■ KEV/CRIT", "■ LOW"} {
					line := lineWith(view, hint)
					if line == "" || lipgloss.Width(line) > width {
						t.Errorf("%s at %dx%d: %q is not fully visible in %q", name, width, height, hint, line)
					}
				}
			}
		}
	}
}

func TestFooterFitsEightyColumns(t *testing.T) {
	list := threeStories(t)
	detail := step(t, step(t, list, tea.KeyMsg{Type: tea.KeyEnter}), runeKey('i'))
	for want, m := range map[string]Model{"■ LOW": list, "run: nadezhda ai": detail} {
		footer := lineWith(screen(m), want)
		if !strings.Contains(footer, "? keys") || lipgloss.Width(footer) > 80 {
			t.Errorf("the line with %q takes %d cells: %q", want, lipgloss.Width(footer), footer)
		}
	}
}

func TestErrorsOfSeveralLinesStayInTheFooter(t *testing.T) {
	m := step(t, threeStories(t), tea.KeyMsg{Type: tea.KeyEnter})
	m = step(t, m, ideateErrMsg{errors.New("status 400: {\n  \"error\": \"no such model\"\n}")})
	if got := lipgloss.Height(m.View()); got != 16 {
		t.Errorf("the view has %d rows in a terminal of 16", got)
	}
	if lineWith(screen(m), "status 400: {") == "" {
		t.Errorf("the reason is missing:\n%s", screen(m))
	}
}

func TestWideHeadlinesLeaveRoomForTheOtherColumns(t *testing.T) {
	data := sampleData()
	data.Scored[0].Cluster.Articles[0].Title = strings.Repeat("脆弱性情報", 30)
	for _, width := range []int{minRenderWidth, 80, 101, 120} {
		m := step(t, New(nil, nil, testNow()), dataMsg{data})
		m = step(t, m, tea.WindowSizeMsg{Width: width, Height: 24})
		row := lineWith(screen(m), "脆弱")
		if !strings.Contains(row, "0.94") || !strings.Contains(row, "KEV") {
			t.Fatalf("at %d columns the row is %q", width, row)
		}
		if got := lipgloss.Width(row); got > width {
			t.Errorf("at %d columns the row takes %d and loses its last columns", width, got)
		}
	}
}

func TestWindowRange(t *testing.T) {
	cases := []struct {
		cursor, capacity, total int
		first, last             int
	}{
		{0, 5, 10, 0, 5},
		{4, 5, 10, 0, 5},
		{5, 5, 10, 1, 6},
		{9, 5, 10, 5, 10},
		{0, 5, 3, 0, 3},
		{2, 5, 3, 0, 3},
		{0, 0, 10, 0, 1},
		{7, 3, 10, 5, 8},
	}
	for _, c := range cases {
		first, last := windowRange(c.cursor, c.capacity, c.total)
		if first != c.first || last != c.last {
			t.Errorf("windowRange(%d, %d, %d) = (%d, %d), want (%d, %d)",
				c.cursor, c.capacity, c.total, first, last, c.first, c.last)
		}
		if c.cursor < c.total && (c.cursor < first || c.cursor >= last) {
			t.Errorf("windowRange(%d, %d, %d) window [%d,%d) excludes cursor",
				c.cursor, c.capacity, c.total, first, last)
		}
	}
}

func TestUndatedHeadlineUsesFetchTime(t *testing.T) {
	c := store.DigestCluster{Articles: []store.DigestArticle{
		{ID: 1, PublishedAt: 100, FetchedAt: 300},
		{ID: 2, FetchedAt: 200},
	}}
	if headlineArticle(c).ID != 2 || sortedArticles(c)[0].ID != 2 {
		t.Error("the undated article should lead both the list and the detail view")
	}
}

func TestHeadlineFreshest(t *testing.T) {
	fresh := store.DigestCluster{Articles: []store.DigestArticle{
		{ID: 1, Title: "older", PublishedAt: 100},
		{ID: 2, Title: "newest", PublishedAt: 300},
		{ID: 3, Title: "mid", PublishedAt: 200},
	}}
	if got := headlineOf(fresh); got != "newest" {
		t.Errorf("headlineOf(fresh) = %q, want newest", got)
	}
	tie := store.DigestCluster{Articles: []store.DigestArticle{
		{ID: 5, Title: "high-id", PublishedAt: 300},
		{ID: 2, Title: "low-id", PublishedAt: 300},
	}}
	if got := headlineOf(tie); got != "low-id" {
		t.Errorf("headlineOf(tie) = %q, want low-id (lowest id on equal time)", got)
	}
	if got := headlineOf(store.DigestCluster{}); got != "(untitled cluster)" {
		t.Errorf("headlineOf(empty) = %q, want (untitled cluster)", got)
	}
}

func TestOpenInBrowser(t *testing.T) {
	m := loadedModel(t)
	var opened string
	m.opener = func(u string) error { opened = u; return nil }

	tm, cmd := m.Update(runeKey('o'))
	m = toModel(t, tm)
	if cmd == nil {
		t.Fatal("pressing o produced no command")
	}
	msg := cmd()
	if opened != "https://krebsonsecurity.com/log4shell" {
		t.Fatalf("opened %q, want the selected cluster's headline url", opened)
	}
	om, ok := msg.(openedMsg)
	if !ok {
		t.Fatalf("open cmd returned %T, want openedMsg", msg)
	}
	m = step(t, m, om)
	if m.status == "" || m.statusErr {
		t.Errorf("after open: status=%q err=%v, want a success status", m.status, m.statusErr)
	}
	if !strings.Contains(m.View(), m.status) {
		t.Error("open status not shown in the view")
	}
	m = step(t, m, runeKey('j'))
	if m.status != "" {
		t.Error("status should clear on the next keypress")
	}
}

func TestOpenURLRejectsNonHTTP(t *testing.T) {
	for _, bad := range []string{"file:///etc/passwd", "javascript:alert(1)", "", "ftp://x/y"} {
		if err := openURL(bad); err == nil {
			t.Errorf("openURL(%q) = nil, want refusal", bad)
		}
	}
}

func TestIdeateDisabledShowsHint(t *testing.T) {
	m := loadedModel(t)
	m = step(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	m = step(t, m, runeKey('i'))
	if !m.statusErr || !strings.Contains(m.status, "nadezhda ai") {
		t.Errorf("i with nil ideator: status=%q err=%v, want a setup hint", m.status, m.statusErr)
	}
	if m.generating {
		t.Error("generating should stay false when ideator is nil")
	}
}

func TestIdeateIgnoredInListView(t *testing.T) {
	m := loadedModel(t)
	m.ideator = func(c store.DigestCluster) (ai.IdeationResult, error) {
		return ai.IdeationResult{Summary: "s", Angles: []string{"a"}, Format: "blog"}, nil
	}
	tm, cmd := m.Update(runeKey('i'))
	m = toModel(t, tm)
	if m.generating || cmd != nil {
		t.Errorf("i in the list must be a no-op: generating=%v cmd=%v", m.generating, cmd)
	}
}

func TestIdeateFlowStoresAndRenders(t *testing.T) {
	m := loadedModel(t)
	m.ideator = func(c store.DigestCluster) (ai.IdeationResult, error) {
		return ai.IdeationResult{Summary: "s", Why: "w", Angles: []string{"angle-one", "angle-two"}, Format: "video"}, nil
	}
	m = step(t, m, tea.KeyMsg{Type: tea.KeyEnter})

	tm, cmd := m.Update(runeKey('i'))
	m = toModel(t, tm)
	if !m.generating || cmd == nil {
		t.Fatalf("after i: generating=%v cmd=%v", m.generating, cmd)
	}

	msg := m.ideateSelected()()
	im, ok := msg.(ideatedMsg)
	if !ok {
		t.Fatalf("ideateSelected produced %T, want ideatedMsg", msg)
	}
	if im.clusterID != 1 || im.result.Summary != "s" {
		t.Fatalf("ideatedMsg = %+v", im)
	}

	m = step(t, m, im)
	if m.generating {
		t.Error("generating still true after ideatedMsg")
	}
	if m.notes[1].Summary != "s" || len(m.notes[1].Angles) != 2 {
		t.Errorf("note not stored: %+v", m.notes[1])
	}

	m = step(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	dv := m.View()
	if !strings.Contains(dv, "AI IDEAS") || !strings.Contains(dv, "angle-one") {
		t.Error("detail view missing the ideation section")
	}
}

func TestIdeateErrorSetsStatus(t *testing.T) {
	m := loadedModel(t)
	m.ideator = func(c store.DigestCluster) (ai.IdeationResult, error) {
		return ai.IdeationResult{}, errors.New("boom")
	}
	m = step(t, m, tea.KeyMsg{Type: tea.KeyEnter})
	m = step(t, m, runeKey('i'))
	msg := m.ideateSelected()()
	em, ok := msg.(ideateErrMsg)
	if !ok {
		t.Fatalf("ideateSelected produced %T, want ideateErrMsg", msg)
	}
	m = step(t, m, em)
	if m.generating {
		t.Error("generating still true after ideateErrMsg")
	}
	if !m.statusErr {
		t.Error("statusErr not set after ideate failure")
	}
}
