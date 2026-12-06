package local

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/n24q02m/skret/internal/provider"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Renamed from TestSave_WriteError, which is not what it asserts: it deletes
// the containing directory, so save() fails at os.CreateTemp and never reaches
// tmp.Write. The old name made save()'s write path look tested when the
// coverage profile shows that block at 0 -- exactly the false comfort the
// per-package floor is meant to stop hiding.
func TestSave_CreateTempError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".secrets.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nsecrets:\n  K: v"), 0o600))

	p := &Provider{filePath: path}
	require.NoError(t, p.load())

	// Make the directory non-writable by removing it and creating a file in its place
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.RemoveAll(dir))

	err := p.save()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "local: create temp")
}

// TestSave_RenameError tests the rename error path in save()
func TestSave_RenameError(t *testing.T) {
	dir := t.TempDir()
	subdir := filepath.Join(dir, "sub")
	require.NoError(t, os.MkdirAll(subdir, 0o700))
	path := filepath.Join(subdir, ".secrets.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nsecrets:\n  K: v"), 0o600))

	p := &Provider{filePath: path}
	require.NoError(t, p.load())

	// Replace the target file with a directory so rename fails
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o700))

	err := p.save()
	assert.Error(t, err)
}

// TestSave_Success tests the full save path succeeds
func TestSave_Success(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".secrets.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nsecrets:\n  K: v"), 0o600))

	p := &Provider{filePath: path}
	require.NoError(t, p.load())

	// Modify data and save
	p.data.Secrets["NEW"] = "value"
	require.NoError(t, p.save())

	// Verify file was written
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Contains(t, string(raw), "NEW")
	assert.Contains(t, string(raw), "value")
}

// TestLoad_MissingFile — missing file is treated as empty (quickstart path).
func TestLoad_MissingFile(t *testing.T) {
	p := &Provider{filePath: filepath.Join(t.TempDir(), "does-not-exist.yaml")}
	require.NoError(t, p.load())
	assert.NotNil(t, p.data.Secrets)
	assert.Empty(t, p.data.Secrets)
}

// TestLoad_ReadError — genuine read error (directory passed as file).
func TestLoad_ReadError(t *testing.T) {
	p := &Provider{filePath: t.TempDir()} // directory, not a file
	err := p.load()
	assert.Error(t, err)
}

// TestLoad_UnmarshalError tests load() with invalid YAML
func TestLoad_UnmarshalError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	require.NoError(t, os.WriteFile(path, []byte("{{{invalid"), 0o600))

	p := &Provider{filePath: path}
	err := p.load()
	assert.Error(t, err)
}

// TestNew_LoadErrorDirectoryAsFile tests load() when filePath points to a
// directory (genuine read error, not just missing file).
func TestNew_LoadErrorDirectoryAsFile(t *testing.T) {
	p := &Provider{filePath: t.TempDir()}
	err := p.load()
	assert.Error(t, err)
}

// TestProvider_Concurrent_Internal tests concurrent access to save()
func TestProvider_Concurrent_Internal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".secrets.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nsecrets: {}"), 0o600))

	p := &Provider{filePath: path}
	require.NoError(t, p.load())

	ctx := context.Background()
	errs := make(chan error, 10)

	for i := 0; i < 5; i++ {
		go func(n int) {
			key := "KEY"
			err := p.Set(ctx, key, "value", provider.SecretMeta{})
			if err != nil {
				errs <- err
			} else {
				errs <- nil
			}
		}(i)
	}

	for i := 0; i < 5; i++ {
		err := <-errs
		assert.NoError(t, err)
	}
}

// TestDelete_SaveError: Delete reports a save failure (e.g. the secrets
// directory vanished mid-flight) instead of returning success with the
// mutation silently lost.
func TestDelete_SaveError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".secrets.yaml")
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\nsecrets:\n  K: v"), 0o600))

	p := &Provider{filePath: path}
	require.NoError(t, p.load())
	require.NoError(t, os.RemoveAll(dir))

	err := p.Delete(context.Background(), "K")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "local: create temp")
}

// TestSplitLines_TrimsCR: audit text with CRLF line endings (Windows
// editors, cross-platform sync) parses to the same entries as LF text —
// the \r preceding each \n is trimmed, LF-only text is untouched.
func TestSplitLines_TrimsCR(t *testing.T) {
	assert.Equal(t, []string{"a", "b", "c"}, splitLines("a\r\nb\r\nc"))
	assert.Equal(t, []string{"a", "b", ""}, splitLines("a\nb\r\n"))
	assert.Equal(t, []string{""}, splitLines(""))
}

func TestSave_EncryptedAndErrorBranches(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".secrets.yaml")

	// Non-legacy encrypted SealWithMeta save branch.
	pEncOK := &Provider{
		filePath: path,
		encCfg:   true,
		keyMat:   "test-passphrase-material",
		data:     localFile{Version: "1", Secrets: map[string]string{"K": "v"}},
	}
	require.NoError(t, pEncOK.save())

	// Legacy SealLegacyWithMeta + ensureKey error branches.
	pLegacy := &Provider{
		filePath:  filepath.Join(dir, ".legacy.yaml"),
		encCfg:    true,
		encLegacy: true,
		keyLegacy: true,
		keyMat:    "legacy-passphrase-material",
		data:      localFile{Version: "1", Secrets: map[string]string{"K": "v"}},
	}
	require.NoError(t, pLegacy.save())

	// Empty keyMat + isolated empty home forces ensureKey failure (non-interactive).
	iso := t.TempDir()
	t.Setenv("HOME", iso)
	t.Setenv("USERPROFILE", iso)
	t.Setenv("APPDATA", iso)
	t.Setenv("LOCALAPPDATA", iso)
	t.Setenv("XDG_CONFIG_HOME", iso)
	t.Setenv("SKRET_AGE_KEY", "")
	t.Setenv("SKRET_AGE_KEY_FILE", "")
	t.Setenv("SKRET_MASTER_KEY", "")
	t.Setenv("SKRET_PASSPHRASE", "")
	pKeyErr := &Provider{
		filePath: path,
		encCfg:   true,
		data:     localFile{Version: "1", Secrets: map[string]string{"K": "v"}},
	}
	assert.Error(t, pKeyErr.save())

	// marshalYAML and sealWithMeta error branches.
	origMarshal := marshalYAML
	t.Cleanup(func() { marshalYAML = origMarshal })
	marshalYAML = func(any) ([]byte, error) { return nil, errors.New("marshal boom") }
	pMarshalErr := &Provider{
		filePath: path,
		data:     localFile{Version: "1", Secrets: map[string]string{"K": "v"}},
	}
	assert.ErrorContains(t, pMarshalErr.save(), "local: marshal")

	origSeal := sealWithMeta
	t.Cleanup(func() { sealWithMeta = origSeal })
	sealWithMeta = func(map[string]string, map[string]string, string) ([]byte, error) {
		return nil, errors.New("seal boom")
	}
	pSealErr := &Provider{
		filePath: path,
		encCfg:   true,
		keyMat:   "pass",
		data:     localFile{Version: "1", Secrets: map[string]string{"K": "v"}},
	}
	assert.ErrorContains(t, pSealErr.save(), "seal boom")
}

func TestAppendAuditEntry_ErrorBranches(t *testing.T) {
	dir := t.TempDir()
	blockingFile := filepath.Join(dir, "blocker")
	require.NoError(t, os.WriteFile(blockingFile, []byte("x"), 0o600))

	// OpenFile failure when target path is an existing directory.
	err := AppendAuditEntry(dir, AuditEntry{KeyNames: []string{"K"}, Op: "get"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "audit: open")

	// Parent path component is a file -> rotateAuditLog or MkdirAll error.
	err = AppendAuditEntry(filepath.Join(blockingFile, "audit.log"), AuditEntry{KeyNames: []string{"K"}, Op: "get"})
	assert.Error(t, err)

	// jsonMarshal failure branch.
	origJSONMarshal := jsonMarshal
	t.Cleanup(func() { jsonMarshal = origJSONMarshal })
	jsonMarshal = func(any) ([]byte, error) { return nil, errors.New("json boom") }
	err = AppendAuditEntry(filepath.Join(dir, "audit.log"), AuditEntry{KeyNames: []string{"K"}, Op: "get"})
	assert.ErrorContains(t, err, "audit: encode entry")
}
