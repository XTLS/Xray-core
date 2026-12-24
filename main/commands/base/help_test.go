package base

import "testing"

func TestFormatArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "empty arg",
			args: []string{""},
			want: `""`,
		},
		{
			name: "plain command",
			args: []string{"base64", "encode"},
			want: "base64 encode",
		},
		{
			name: "empty subcommand",
			args: []string{"base64", ""},
			want: `base64 ""`,
		},
		{
			name: "space in subcommand",
			args: []string{"base64", "encode file"},
			want: `base64 "encode file"`,
		},
		{
			name: "whitespace only",
			args: []string{" "},
			want: `" "`,
		},
		{
			name: "control character",
			args: []string{"run\n"},
			want: `"run\n"`,
		},
		{
			name: "literal quotes",
			args: []string{`""`},
			want: `"\"\""`,
		},
		{
			name: "invalid utf8",
			args: []string{"\xff"},
			want: `"\xff"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatArgs(tc.args); got != tc.want {
				t.Fatalf("formatArgs(%q) = %q, want %q", tc.args, got, tc.want)
			}
		})
	}
}
