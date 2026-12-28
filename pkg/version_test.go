package npm

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewVersion(t *testing.T) {
	tests := []struct {
		input   string
		want    string
		wantErr bool
	}{
		{input: "1.2.3", want: "1.2.3"},
		{input: "v1.2.3", want: "1.2.3"},
		{input: "v1.2.3-beta.1+build.1", want: "1.2.3-beta.1+build.1"},

		// node-semver rejects these in strict mode
		{input: "vv1.2.3", wantErr: true},
		{input: "V1.2.3", wantErr: true},
		{input: "v 1.2.3", wantErr: true},
		{input: "=1.2.3", wantErr: true},
		{input: "v1.2", wantErr: true},
		{input: "v", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := NewVersion(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got.String())
		})
	}
}
