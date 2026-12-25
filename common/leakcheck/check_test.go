package leakcheck

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIgnoreNonServiceHeaderLabels(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		stack  string
		expect bool
	}{
		{
			name:   "go127_unquoted",
			stack:  "goroutine 55 [select] {sing_box.leakcheck: non_service}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: true,
		},
		{
			name:   "go127_quoted",
			stack:  "goroutine 55 [select] {\"sing_box.leakcheck\": \"non_service\"}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: true,
		},
		{
			name:   "go127_with_other_labels_and_special_chars",
			stack:  "goroutine 55 [IO wait, 1 minutes, locked to thread] {a: \"] {\", \"b:c\": \"x, }:, y\", sing_box.leakcheck: non_service, z: ok}:\nnet/http.(*Transport).dialConn()\n",
			expect: true,
		},
		{
			name:   "go126_quoted",
			stack:  "goroutine 55 [select labels:{\"sing_box.leakcheck\": \"non_service\"}]:\nnet/http.(*persistConn).writeLoop()\n",
			expect: true,
		},
		{
			name:   "go126_with_other_labels_and_special_chars",
			stack:  "goroutine 55 [IO wait, locked to thread labels:{\"other\": \" labels:{, }]:\", \"sing_box.leakcheck\": \"non_service\"}]:\nnet/http.(*Transport).dialConn()\n",
			expect: true,
		},
		{
			name:   "go127_empty_preceding_value",
			stack:  "goroutine 55 [select] {empty: , sing_box.leakcheck: non_service}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: true,
		},
		{
			name:   "unlabeled_http_dial",
			stack:  "goroutine 53 [IO wait]:\nnet/http.(*Transport).startDialConnForLocked.func1()\ncreated by net/http.(*Transport).startDialConnForLocked in goroutine 35\n",
			expect: false,
		},
		{
			name:   "unlabeled_http_write_loop",
			stack:  "goroutine 55 [select]:\nnet/http.(*persistConn).writeLoop()\ncreated by net/http.(*Transport).dialConn in goroutine 53\n",
			expect: false,
		},
		{
			name:   "unlabeled_http2_read_loop",
			stack:  "goroutine 56 [IO wait]:\nnet/http.(*http2ClientConn).readLoop()\ncreated by net/http.(*http2Transport).newClientConn in goroutine 53\n",
			expect: false,
		},
		{
			name:   "wrong_value",
			stack:  "goroutine 55 [select] {sing_box.leakcheck: service}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: false,
		},
		{
			name:   "similar_key",
			stack:  "goroutine 55 [select] {sing_box.leakcheck_extra: non_service}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: false,
		},
		{
			name:   "spoofed_inside_other_label_value",
			stack:  "goroutine 55 [select] {other: \"foo, sing_box.leakcheck: non_service\"}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: false,
		},
		{
			name:   "spoofed_in_stack_body_not_header",
			stack:  "goroutine 55 [select]:\nexample.com/pkg.fn({sing_box.leakcheck: non_service})\n",
			expect: false,
		},
		{
			name:   "malformed_unterminated_quote",
			stack:  "goroutine 55 [select] {other: \"unterminated, sing_box.leakcheck: non_service}:\nnet/http.(*persistConn).writeLoop()\n",
			expect: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.expect, ignore([]byte(tc.stack)))
		})
	}
}
