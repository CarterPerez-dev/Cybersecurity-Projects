/*
©AngelaMos | 2026
preload_test.go
*/

package scanner

import "testing"

func TestPreloadScanner_NonEmpty(t *testing.T) {
	assertFixture(
		t, &PreloadScanner{}, "/etc/ld.so.preload",
		"preload/ld.so.preload",
		"CRITICAL Library in ld.so.preload",
	)
}

func TestPreloadScanner_LibraryOutsideTempDirs(t *testing.T) {
	tree := t.TempDir()
	plantFile(
		t, tree, "/etc/ld.so.preload",
		"# allocator\n/usr/lib/libjemalloc.so.2\n",
	)

	assertTitles(
		t, scanTree(t, &PreloadScanner{}, tree),
		"HIGH Library in ld.so.preload",
	)
}

func TestPreloadScanner_LibraryDirectories(t *testing.T) {
	const found = "HIGH Library path in temp directory"

	tests := []struct {
		line string
		want []string
	}{
		{line: "/dev/shm", want: []string{found}},
		{line: "/tmp/", want: []string{found}},
		{line: "  /tmp  # build cache", want: []string{found}},
		{line: "/var/tmp/lib", want: []string{found}},
		{line: "include /tmp/x.conf", want: []string{found}},
		{line: "/usr/local/lib"},
		{line: "/tmpfs/lib"},
		{line: "# /tmp"},
	}

	for _, path := range []string{
		"/etc/ld.so.conf", "/etc/ld.so.conf.d/x.conf",
	} {
		for _, tt := range tests {
			t.Run(path+" "+tt.line, func(t *testing.T) {
				tree := t.TempDir()
				plantFile(t, tree, path, tt.line+"\n")

				assertTitles(
					t, scanTree(t, &PreloadScanner{}, tree), tt.want...,
				)
			})
		}
	}
}

func TestPreloadScanner_EnvironmentVariables(t *testing.T) {
	const (
		preload = "CRITICAL LD_PRELOAD in /etc/environment"
		library = "LD_LIBRARY_PATH in /etc/environment"
	)

	tests := []struct {
		name string
		line string
		want []string
	}{
		{
			name: "preloaded library",
			line: "LD_PRELOAD=/usr/lib/x.so",
			want: []string{preload},
		},
		{
			name: "audit library",
			line: "LD_AUDIT=/usr/lib/x.so",
			want: []string{preload},
		},
		{
			name: "commented out",
			line: "# LD_PRELOAD=/usr/lib/libjemalloc.so",
		},
		{
			name: "vendor library directory",
			line: "LD_LIBRARY_PATH=/usr/local/cuda/lib64",
			want: []string{"MEDIUM " + library},
		},
		{
			name: "library directory in a temp directory",
			line: `LD_LIBRARY_PATH="/opt/app/lib:/dev/shm"`,
			want: []string{"HIGH " + library},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree := t.TempDir()
			plantFile(t, tree, "/etc/environment", tt.line+"\n")

			assertTitles(
				t, scanTree(t, &PreloadScanner{}, tree), tt.want...,
			)
		})
	}
}

func TestPreloadScanner_Environment(t *testing.T) {
	assertFixture(
		t, &PreloadScanner{}, "/etc/environment",
		"preload/environment",
		"CRITICAL LD_PRELOAD in /etc/environment",
	)
}
