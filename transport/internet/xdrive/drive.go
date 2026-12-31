package xdrive

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/dice"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	flatSeparator        = "~"
	driveInlineLimit     = 12 << 10 // Announcement JSON before Base64 (16,384 characters).
	driveMaxAnnounce     = 1 << 20
	driveMaxInflight     = 64
	driveMaxAttempts     = 8
	driveTimeout         = time.Minute
	driveReconnectGrace  = 45 * time.Second
	driveRequestSpacing  = time.Second / 80
	driveInitialBackoff  = 200 * time.Millisecond
	driveMaxBackoff      = 8 * time.Second
	driveMaxCooldownWait = 5 * time.Minute
	cleanupRetryDelay    = 2 * time.Second
	cleanupSessionPause  = time.Second
	filesURL             = "https://www.googleapis.com/drive/v3/files"
	uploadURL            = "https://www.googleapis.com/upload/drive/v3/files"
)

// Bound publication so the listener knows how long to retain the announcement.
const driveAnnouncementTimeout = driveTimeout + driveReconnectGrace

const (
	driveMediaVisibilityAttempts = 2 // First stale response and one retry.
	driveSpanRescueInterval      = 5 * time.Second
)

const driveAdmissionProperty = "xdriveAccepted"

var (
	errAnnouncementClaimed    = errors.New("Drive announcement already claimed")
	errInvalidAnnouncement    = errors.New("invalid Drive announcement")
	errDriveCooldown          = errors.New("Drive retry delay exceeds the local wait budget")
	errDriveUnappliedCooldown = errors.New("Drive write was not applied during cooldown")
)

type (
	headKey       struct{}
	mediaHeadKey  struct{} // <-chan struct{}, closed on promotion
	mediaSeqKey   struct{} // int64, for request retry diagnostics
	mediaReadKey  struct{}
	spanRescueKey struct{}
)

type alternateMetadataKey struct{} // One head GET on the ordinary HTTP connection.

type spanRescue struct {
	promoted <-chan struct{} // Recheck an idle request when its slot reaches the head.
	eligible func() bool
}

type mediaRead struct {
	lane, stalled   *connLane // This span's last GET and the lane to skip on its next attempt.
	size            int
	byteRange       string
	visibilityReads int       // Starts at the first stale response and ends on payload progress.
	progress        func(int) // Timing only: receipt of a tagged block does not release ring credit.
	consume         func(*http.Response) error
}

type driveLane int

const (
	metadataLane driveLane = iota
	priorityLane
	mediaLane
	laneCount
)

type driveStorage struct {
	*driveShared
	clients     [laneCount]*http.Client
	child       bool
	boundFolder string
	unchecked   sync.Map // peer-selected ID -> expected name, until first verified access
}

type driveShared struct {
	folder, space, tokenForm           string
	tokenClient                        *http.Client
	pools                              [laneCount]*connPool
	permits                            [laneCount]chan struct{}
	headMedia                          chan struct{} // reserved HTTP permits, same media pool
	mu                                 sync.Mutex
	oauth                              atomic.Pointer[driveToken]
	coolUntil, nextRequest, nextDelete time.Time
	coolDelay                          time.Duration
	tokenLock                          chan struct{}
}

func newDriveStorage(settings *internet.MemoryStreamConfig, config *Config) (*driveStorage, error) {
	if config.RemoteFolder == "" || len(config.Secrets) != 3 || slices.Contains(config.Secrets, "") {
		return nil, errors.New("Drive requires a folder ID, client ID, client secret and refresh token")
	}
	hosts := new(sync.Map)
	client := func(ctx context.Context) *http.Client {
		return newServiceClient(ctx, hosts, settings, driveTimeout, driveMaxInflight)
	}
	mediaConns := cmp.Or(max(config.Xmux.GetMaxConnections().GetTo(), 0), 4)
	s := &driveStorage{driveShared: &driveShared{
		folder: config.RemoteFolder, space: "drive",
		tokenForm: url.Values{
			"client_id": {config.Secrets[0]}, "client_secret": {config.Secrets[1]},
			"refresh_token": {config.Secrets[2]}, "grant_type": {"refresh_token"},
		}.Encode(),
		tokenLock: make(chan struct{}, 1),
		headMedia: make(chan struct{}, min(4, mediaConns)),
	}}
	if s.folder == "appDataFolder" {
		s.space = s.folder
	}
	for i, limit := range [laneCount]int{48, 8, min(driveMaxInflight, 4*int(mediaConns))} {
		newClient := client
		if driveLane(i) == mediaLane {
			newClient = func(ctx context.Context) *http.Client {
				c := client(ctx)
				if h2, ok := c.Transport.(*serviceTransport).secure.(*browserH2); ok {
					// A slow DATA write can delay PING behind it. Let the request's
					// progress watchdog decide when an active media request has stalled.
					profile := *h2.h2.HTTP2
					profile.PingTimeout = driveTimeout
					h2.h2.HTTP2 = &profile
				}
				return c
			}
		}
		s.pools[i] = newConnPool(config.Xmux, [laneCount]int32{0, 0, mediaConns}[i], newClient)
		s.permits[i] = make(chan struct{}, limit)
	}
	s.tokenClient = client(s.pools[metadataLane].ctx) // Root-owned, independent of session leases.
	s.tokenClient.Timeout, s.tokenClient.CheckRedirect = 30*time.Second, driveRedirect
	return s.openClients(), nil
}

// Redirect reads only: never convert a mutation to GET or forward a refresh form.
func driveRedirect(req *http.Request, via []*http.Request) error {
	if via[0].Method != http.MethodGet || req.URL.Scheme != "https" || len(via) >= 10 {
		return http.ErrUseLastResponse
	}
	return nil
}

func (s *driveStorage) openClients() *driveStorage {
	for i, pool := range s.pools {
		s.clients[i] = &http.Client{Transport: &sessionTransport{pool: pool}, CheckRedirect: driveRedirect}
	}
	return s
}

func (s *driveStorage) session() backend {
	return (&driveStorage{driveShared: s.driveShared, child: true}).openClients()
}

func (s *driveStorage) Close() error {
	for i, c := range s.clients {
		c.Transport.(*sessionTransport).Close()
		if !s.child {
			s.pools[i].Close()
		}
	}
	if !s.child {
		s.tokenClient.CloseIdleConnections()
	}
	return nil
}

func flatten(name string) string { return strings.ReplaceAll(name, "/", flatSeparator) }

func (s *driveStorage) getMedia(ctx context.Context, id string, limit int64) ([]byte, error) {
	return s.request(ctx, mediaLane, http.MethodGet, filesURL+"/"+url.PathEscape(id)+"?alt=media&supportsAllDrives=true", "", nil, limit, nil)
}

var driveQueryEscapes = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

type tokenRetry struct{ error }

func (e tokenRetry) Unwrap() error { return e.error }

type authError string

func (e authError) Error() string {
	return "Google rejected the OAuth credentials (" + string(e) + "); create a new refresh token, see the XDRIVE setup guide"
}

func isAuthError(err error) bool {
	_, rejected := err.(authError)
	return rejected
}

type driveToken struct {
	AccessToken string    `json:"access_token"`
	ExpiresIn   int64     `json:"expires_in"`
	ErrorCode   authError `json:"error"`
	err         error
	expires     time.Time
}

func (s *driveStorage) refreshToken(ctx context.Context, token *driveToken) error {
	ctx = context.WithValue(ctx, spanRescueKey{}, spanRescue{}) // A stalled media span cannot shorten an OAuth POST.
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://oauth2.googleapis.com/token", strings.NewReader(s.tokenForm))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.tokenClient.Do(req)
	if err != nil {
		return tokenRetry{errors.New("failed to refresh the access token").Base(err)}
	}
	defer resp.Body.Close()
	status := resp.StatusCode
	if retryableStatus(status) || status == http.StatusRequestTimeout {
		s.delayRequests(resp.Header) // Honor Retry-After even when the error body is truncated.
		return tokenRetry{errors.New("the token endpoint answered ", status)}
	}

	body, err := readLimited(resp.Body, 1<<20)
	switch {
	case err == errDriveSize:
		return err
	case err != nil:
		return tokenRetry{errors.New("failed to read the token response").Base(err)}
	case status == http.StatusOK:
		if err := json.Unmarshal(body, token); err != nil {
			return errors.New("failed to parse the token response").Base(err)
		}
		if token.AccessToken == "" || token.ExpiresIn <= 0 || token.ExpiresIn > math.MaxInt64/int64(time.Second) {
			return errors.New("the token endpoint returned an invalid access token or lifetime")
		}
		life := time.Duration(token.ExpiresIn) * time.Second
		token.expires = time.Now().Add(life - min(time.Minute, life/5))
		return nil
	case status == 400 || status == 401 || status == 403:
		if json.Unmarshal(body, token) == nil && slices.Contains([]authError{"invalid_grant", "invalid_client", "unauthorized_client"}, token.ErrorCode) {
			return token.ErrorCode
		}
	}
	return errors.New("the token endpoint answered ", status)
}

func jitter(backoff time.Duration) time.Duration {
	half := backoff / 2 // All callers use positive millisecond-scale delays.
	return half + time.Duration(dice.RollInt63n(int64(half)))
}

func rateLimited(payload []byte) bool {
	type quotaReason struct{ Reason string }
	var parsed struct {
		Error struct {
			Status string
			Errors []quotaReason
		}
	}
	quota := func(item quotaReason) bool {
		return slices.Contains([]string{"rateLimitExceeded", "userRateLimitExceeded", "sharingRateLimitExceeded"}, item.Reason)
	}
	return json.Unmarshal(payload, &parsed) == nil && (parsed.Error.Status == "RESOURCE_EXHAUSTED" || slices.ContainsFunc(parsed.Error.Errors, quota))
}

func retryableStatus(status int) bool {
	return slices.Contains([]int{429, 500, 502, 503, 504}, status)
}

func (s *driveStorage) delayRequests(h http.Header) time.Duration {
	now := time.Now()
	retryAt := now
	if raw := h.Get("Retry-After"); raw != "" && strings.Trim(raw, "0123456789") == "" {
		if seconds, err := strconv.ParseUint(raw, 10, 64); err == nil && seconds <= uint64(math.MaxInt64/time.Second) {
			retryAt = now.Add(time.Duration(seconds) * time.Second)
		}
	} else if until, err := http.ParseTime(raw); err == nil {
		server, _ := http.ParseTime(h.Get("Date"))
		retryAt = until.Add(now.Sub(cmp.Or(server, now))) // Prefer Drive's clock to avoid local skew.
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delay := s.coolUntil.Sub(now)
	if delay <= 0 {
		if delay < -time.Minute {
			s.coolDelay = 0
		}
		s.coolDelay = min(30*time.Second, max(2*time.Second, 2*s.coolDelay))
		s.coolUntil = now.Add(jitter(s.coolDelay))
	}
	if retryAt.After(s.coolUntil) {
		s.coolUntil = retryAt
	}
	if s.nextRequest.Before(s.coolUntil) {
		s.nextRequest = s.coolUntil
	}
	delay = time.Until(s.coolUntil)
	errors.LogDebug(context.Background(), "xdrive cooldown ", delay)
	return delay
}

// Reads and token refreshes share a pacing clock. Cleanup has its own clock.
func (s *driveStorage) pace(ctx context.Context, next *time.Time, interval time.Duration) error {
	limit := time.Now().Add(driveMaxCooldownWait)
	for {
		s.mu.Lock()
		if next.After(limit) {
			s.mu.Unlock()
			return cmp.Or[error](ctx.Err(), errDriveCooldown)
		}
		now := time.Now()
		delay := max(0, next.Sub(now))
		*next = now.Add(delay).Add(interval)
		s.mu.Unlock()
		if err := sleepContext(ctx, delay); err != nil || next != &s.nextRequest || !s.cooling() {
			return err
		}
	}
}

// Join the wire parts once. A nil tag leaves an announcement body unchanged.
func multipartBody(metadata, data, tag []byte) ([]byte, string) {
	for {
		boundary := rand.Text()
		parts := [][]byte{
			[]byte("--" + boundary + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n"), metadata,
			[]byte("\r\n--" + boundary + "\r\nContent-Type: application/octet-stream\r\n\r\n"),
		}
		for block := range slices.Chunk(data, slotTagBlock) {
			parts = append(parts, tag, block)
		}
		parts = append(parts, []byte("\r\n--"+boundary+"--\r\n"))
		body := slices.Concat(parts...)
		if bytes.Count(body, []byte(boundary)) == 3 { // No collision in metadata, media, or across a tag.
			return body, "multipart/related; boundary=" + boundary
		}
	}
}

// Serialize refreshes; a 401 can invalidate the cache while a refresh is in flight.
func (s *driveStorage) accessToken(ctx context.Context) (*driveToken, error) {
	if cached := s.oauth.Load(); cached != nil && cached.err == nil && time.Now().Before(cached.expires) {
		return cached, nil
	}
	if err := sendUntil(ctx, s.tokenLock, struct{}{}, nil, nil); err != nil {
		return nil, err
	}
	defer func() { <-s.tokenLock }()
	if cached := s.oauth.Load(); cached != nil && (isAuthError(cached.err) || time.Now().Before(cached.expires)) {
		if _, transient := cached.err.(tokenRetry); !transient {
			return cached, cached.err
		}
		if err := sleepContext(ctx, time.Until(cached.expires)); err != nil {
			return nil, err
		}
	}
	if err := s.pace(ctx, &s.nextRequest, driveRequestSpacing); err != nil {
		return nil, err
	}
	var token driveToken
	if err := s.refreshToken(ctx, &token); err != nil {
		token = driveToken{err: err, expires: time.Now().Add(time.Second)}
	}
	if token.err == nil || ctx.Err() == nil {
		s.oauth.Store(&token)
	}
	return &token, token.err
}

func sleepContext(ctx context.Context, d time.Duration) error {
	return waitFor(ctx, time.After(d), nil)
}

func waitFor[T any](ctx context.Context, event <-chan T, wake <-chan struct{}) error {
	select {
	case <-ctx.Done():
	case <-event:
	case <-wake:
	}
	return ctx.Err()
}

func (s *driveStorage) cooling() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.coolUntil)
}

var (
	errDriveSize    = errors.New("Drive response exceeds size limit")
	errDriveScope   = errors.New("Drive file does not belong to the announced session")
	errDriveRange   = errors.New("Drive range not yet available")
	errCredit       = errors.New("invalid receiver watermark")
	driveStatusErrs = map[int]error{http.StatusNotFound: errNotFound, http.StatusRequestedRangeNotSatisfiable: errDriveRange}
)

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, errDriveSize
	}
	return b, err
}

// Uploads honor a shared Drive cooldown without reserving a request time.
func (s *driveStorage) waitWrite(ctx context.Context) error {
	limit := time.Now().Add(driveMaxCooldownWait)
	for {
		s.mu.Lock()
		until := s.coolUntil
		s.mu.Unlock()
		if until.After(limit) {
			return cmp.Or[error](ctx.Err(), errDriveCooldown)
		}
		delay := time.Until(until)
		if delay <= 0 {
			return ctx.Err()
		}
		if err := sleepContext(ctx, delay); err != nil {
			return err
		}
	}
}

type driveClock struct {
	served, observed time.Time // Drive and local times at header arrival.
	write            *driveWriteTiming
	elapsed          time.Duration
}

type driveWriteSample struct {
	at      time.Time
	elapsed time.Duration
}

type driveWriteTiming struct {
	active atomic.Int32
	sample atomic.Pointer[driveWriteSample]
}

func (s *driveStorage) request(ctx context.Context, lane driveLane, method, target, contentType string, body []byte, limit int64, clock *driveClock) (data []byte, err error) {
	return s.requestAttempts(ctx, lane, method, target, contentType, body, limit, clock, driveMaxAttempts)
}

func (s *driveStorage) requestAttempts(ctx context.Context, lane driveLane, method, target, contentType string, body []byte, limit int64, clock *driveClock, attempts int) (data []byte, err error) {
	read := method == http.MethodGet
	stream, _ := ctx.Value(mediaReadKey{}).(*mediaRead)
	if lane == metadataLane && ctx.Value(headKey{}) != nil && method != http.MethodDelete {
		lane = priorityLane
	}
	client := s.clients[lane]
	alternateMetadata := read && lane == priorityLane && ctx.Value(alternateMetadataKey{}) != nil
	if alternateMetadata {
		// Keep the priority permit, but use the other metadata connection once.
		client, attempts = s.clients[metadataLane], 1
	}
	head, _ := ctx.Value(mediaHeadKey{}).(<-chan struct{})
	permits := s.permits[lane]
	unauthorized := 0
	mutation := method == http.MethodPost || method == http.MethodPatch
	writeMayHaveSucceeded := false
	send := func() (bool, error) {
		token, err := s.accessToken(ctx)
		if err != nil {
			_, retry := err.(tokenRetry) // No file request has been sent yet.
			return retry, err
		}
		for isClosedChan(head) || sendUntil(ctx, permits, struct{}{}, head, nil) != nil {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			permits, head = s.headMedia, nil // Promotion also moves waiters out of the ordinary queue.
		}
		defer func() { <-permits }()
		req, buildErr := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if buildErr != nil {
			return false, buildErr
		}
		if mutation {
			if err := s.waitWrite(ctx); err != nil {
				return false, err
			}
		} else if err := s.pace(ctx, &s.nextRequest, driveRequestSpacing); err != nil {
			return false, err
		}
		if s.oauth.Load() != token || !time.Now().Before(token.expires) {
			return true, errors.New("Drive access token became stale while queued")
		}
		req.Header.Set("Authorization", "Bearer "+token.AccessToken)
		if stream != nil && stream.byteRange != "" {
			req.Header.Set("Range", stream.byteRange)
			req.Header.Set("Accept-Encoding", "identity")
		} else if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.GetBody = nil // Reads have no body; never let the transport rewind an upload.
		if stream != nil && stream.visibilityReads != 0 {
			stream.visibilityReads++
		}
		var writeStart time.Time
		if clock != nil && clock.write != nil {
			clock.write.active.Add(1)
			defer clock.write.active.Add(-1)
			writeStart = time.Now()
		}
		writeMayHaveSucceeded = mutation
		resp, err := client.Do(req)
		if err != nil {
			return read && errors.Cause(err) != errSessionClosed, err
		}
		defer resp.Body.Close()
		status := resp.StatusCode
		switch success := status/100 == 2; {
		case success && stream != nil:
			return false, stream.consume(resp)
		case success && read && lane == mediaLane && status != http.StatusOK:
			return false, fmt.Errorf("expected HTTP 200 for Drive media announcement, got %d", status)
		case success:
			if clock != nil && clock.write == nil {
				clock.observed = time.Now()
				clock.served, _ = http.ParseTime(resp.Header.Get("Date"))
			}
			data, err = readLimited(resp.Body, limit)
			if err == nil && !writeStart.IsZero() {
				clock.elapsed = time.Since(writeStart)
			}
			return read && err != errDriveSize, err // Only a buffered GET can discard a partial read.
		case method == http.MethodPost && status >= 500 && retryableStatus(status):
			if resp.Header.Get("Retry-After") != "" {
				s.delayRequests(resp.Header)
			}
			return false, retryableDriveCreate{fmt.Errorf("Drive %s: HTTP %d", method, status)}
		case status == 429 || status == 503 && resp.Header.Get("Retry-After") != "":
			delay := s.delayRequests(resp.Header) // Other lanes must not wait for this error body to finish.
			if status == 429 {
				writeMayHaveSucceeded = false
				if mutation && delay > driveMaxCooldownWait {
					return false, errDriveUnappliedCooldown
				}
			}
			return read || status == 429, fmt.Errorf("Drive %s: HTTP %d", method, status)
		}
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		switch {
		case status == http.StatusForbidden && rateLimited(detail):
			writeMayHaveSucceeded = false
			if s.delayRequests(resp.Header) > driveMaxCooldownWait && mutation {
				return false, errDriveUnappliedCooldown
			}
			return true, fmt.Errorf("Drive %s: quota rate limit (HTTP 403)", method)
		case status == http.StatusUnauthorized:
			writeMayHaveSucceeded = false
			s.oauth.CompareAndSwap(token, nil)
			if alternateMetadata {
				return false, errors.New("Drive metadata retry returned HTTP 401") // The next priority poll refreshes the token.
			}
			unauthorized++
			if unauthorized == 1 {
				return true, errors.New("Drive rejected the current access token (HTTP 401)")
			}
			return false, authError("401")
		}
		err = fmt.Errorf("Drive %s: HTTP %d: %s", method, status, detail)
		if (method == http.MethodPost || method == http.MethodPatch) && (status == 400 || status == 413) {
			return false, refusedPayload{err}
		}
		return read && retryableStatus(status), cmp.Or(driveStatusErrs[status], err)
	}
	for attempt := 1; ; attempt++ {
		retry, err := send()
		if err == errDriveCooldown && mutation && !writeMayHaveSucceeded {
			return data, errDriveUnappliedCooldown
		}
		if attempt > 1 && clock != nil && clock.write != nil {
			clock.elapsed = 0 // Do not use a retried mutation as a service sample.
		}
		if errors.Cause(err) == errStalled {
			if stream != nil {
				stream.stalled = stream.lane
			} else if rescue, _ := ctx.Value(spanRescueKey{}).(spanRescue); rescue.eligible != nil {
				return nil, err // Let slot discovery retry metadata with its current head priority.
			}
			ctx = context.WithValue(ctx, spanRescueKey{}, spanRescue{})
		}
		if err == nil || !retry || attempt == attempts || ctx.Err() != nil {
			return data, err
		}
		if stream != nil && stream.visibilityReads >= driveMediaVisibilityAttempts {
			return data, err
		}
		errors.LogDebug(ctx, "xdrive request retry seq ", ctx.Value(mediaSeqKey{}), " method ", method, " attempt ", attempt+1, " err ", err)
		if err := sleepContext(ctx, jitter(min(driveMaxBackoff, driveInitialBackoff<<(attempt-1)))); err != nil {
			return data, err
		}
	}
}

type driveFile struct {
	Properties  map[string]string `json:"properties,omitempty"`
	MimeType    string            `json:"mimeType,omitempty"`
	Trashed     bool              `json:"trashed,omitempty"`
	CreatedTime string            `json:"createdTime,omitempty"`
	ID          string            `json:"id,omitempty"`
	Name        string            `json:"name,omitempty"`
	Description string            `json:"description,omitempty"`
	Parents     []string          `json:"parents,omitempty"`
}

func (f driveFile) regular() bool {
	return f.MimeType != "" && !strings.HasPrefix(f.MimeType, "application/vnd.google-apps.")
}

type driveWriteCredit struct {
	cached func() bool
	poll   func(context.Context) (bool, error)
	timing *driveWriteTiming
}

func (s *driveStorage) writeFile(ctx context.Context, id, name string, f driveFile, payload, tag []byte, checkACK *driveWriteCredit) error {
	method, path := http.MethodPatch, "/"+url.PathEscape(id)
	if name != "" {
		method, path = http.MethodPost, ""
		f.ID, f.Name = id, flatten(name)
		f.MimeType, f.Parents = "application/octet-stream", []string{s.folder}
	} else if _, pending := s.unchecked.Load(id); pending {
		if _, err := s.readFile(ctx, id, "description"); err != nil {
			return err
		}
	}
	md, _ := json.Marshal(f)
	path += "?fields=id&supportsAllDrives=true"
	lane, target, typ := metadataLane, filesURL+path, "application/json"
	if payload != nil {
		lane, target = mediaLane, uploadURL+path+"&uploadType=multipart"
		md, typ = multipartBody(md, payload, tag)
	}
	write := func(ctx context.Context, attempts int) error {
		var clock *driveClock
		if checkACK != nil && checkACK.timing != nil && attempts == driveMaxAttempts {
			clock = &driveClock{write: checkACK.timing}
		}
		data, err := s.requestAttempts(ctx, lane, method, target, typ, md, 4096, clock, attempts)
		if err != nil {
			return err
		}
		var reply driveFile
		if json.Unmarshal(data, &reply) == nil && reply.ID == id {
			s.unchecked.Delete(id)
			if clock != nil && clock.elapsed > 0 {
				clock.write.sample.Store(&driveWriteSample{at: time.Now(), elapsed: clock.elapsed})
			}
			return nil
		}
		return errors.New("unexpected Drive file ID in write response")
	}
	err := write(ctx, driveMaxAttempts)
	if err == nil {
		return nil
	}
	if err == errDriveUnappliedCooldown {
		return errDriveCooldown
	}
	if _, refused := err.(refusedPayload); refused || isAuthError(err) || ctx.Err() != nil {
		return err
	}
	if _, retry := err.(retryableDriveCreate); retry && name != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, driveReconnectGrace)
		defer cancel()
		// A generated ID fences the replay. Leave time for readback after an ambiguous reply.
		replay, stop := context.WithTimeout(ctx, driveReconnectGrace/2)
		if sleepContext(replay, jitter(driveInitialBackoff)) == nil && write(replay, 1) == nil {
			stop()
			return nil
		}
		stop()
	}
	if owner := f.Properties[driveAdmissionProperty]; owner != "" {
		stored, readErr := s.readFile(ctx, id, "properties")
		if readErr != nil {
			return fmt.Errorf("%w (claim readback: %v)", err, readErr)
		}
		if stored.Properties[driveAdmissionProperty] != owner {
			return errAnnouncementClaimed
		}
		return nil
	}
	verify, cancel := context.WithTimeout(ctx, driveReconnectGrace) // GETs only; never replay an ambiguous mutation.
	var probes sync.WaitGroup
	defer probes.Wait() // Release neither the slot nor the session lease with a confirmation GET still running.
	defer cancel()
	confirmed := make(chan struct{}, 2) // Either probe can finish while the other GET is stuck.
	priority := context.WithValue(verify, headKey{}, true)
	probe := func(ctx context.Context, delay time.Duration, check func(context.Context) (bool, error)) {
		for backoff := driveInitialBackoff; sleepContext(ctx, delay) == nil; backoff = min(2*backoff, 2*time.Second) {
			switch match, err := check(ctx); {
			case match:
				confirmed <- struct{}{}
			case err != errDriveScope && !isAuthError(err):
				delay = backoff
				continue
			case ctx == priority:
				cancel() // Only a failed exact probe can end confirmation early.
			}
			return
		}
	}
	var cachedTick <-chan time.Time
	if checkACK != nil {
		if verify.Err() == nil && checkACK.cached() {
			return nil
		}
		probes.Go(func() { probe(context.WithValue(verify, headKey{}, nil), driveInitialBackoff, checkACK.poll) })
		// In-band credit may arrive while both readback requests are waiting.
		ticker := time.NewTicker(driveInitialBackoff)
		defer ticker.Stop()
		cachedTick = ticker.C
	}
	exact := func(ctx context.Context) (bool, error) {
		stored, err := s.readFile(ctx, id, "description")
		match := err == nil && stored.Description == f.Description
		if match && f.Description == "" && payload != nil { // A media announcement needs a full body comparison.
			data, err := s.getMedia(ctx, id, int64(len(payload)))
			return err == nil && bytes.Equal(data, payload), err
		}
		return match, err
	}
	probes.Go(func() { probe(priority, 0, exact) })
	for {
		select {
		case <-confirmed:
			if verify.Err() != nil {
				return err
			}
			return nil
		case <-verify.Done():
			return err
		case <-cachedTick:
			if verify.Err() == nil && checkACK.cached() {
				return nil
			}
		}
	}
}

type (
	refusedPayload       struct{ error }
	retryableDriveCreate struct{ error }
)

func (s *driveStorage) getJSON(ctx context.Context, target string, limit int64, v any, clock *driveClock) error {
	data, err := s.request(ctx, metadataLane, http.MethodGet, target, "", nil, limit, clock)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func (s *driveStorage) readFile(ctx context.Context, id, fields string) (driveFile, error) {
	var f driveFile
	name, pending := s.unchecked.Load(id)
	if pending {
		fields += ",name,parents,trashed,mimeType"
	}
	target := filesURL + "/" + url.PathEscape(id) + "?fields=" + fields + "&supportsAllDrives=true"
	if err := s.getJSON(ctx, target, 64<<10, &f, nil); err != nil || !pending {
		return f, err
	}
	if !f.regular() || f.Trashed || f.Name != name || !slices.Contains(f.Parents, s.boundFolder) {
		return driveFile{}, errDriveScope
	}
	s.unchecked.Delete(id)
	return f, nil
}

// Stream the entire body once. Resume an interrupted GET at the tagged block
// containing the next undelivered byte, even if Drive returns the whole file.
func (s *driveStorage) readFrameStream(ctx context.Context, id string, f slotFrame, out chan<- []byte, verifiedFrame *atomic.Int64, received func(int)) error {
	ctx = context.WithValue(ctx, mediaSeqKey{}, f.seq)
	head := ctx.Value(mediaHeadKey{}).(<-chan struct{})
	ctx = context.WithValue(ctx, spanRescueKey{}, spanRescue{head, func() bool {
		return verifiedFrame.Load() > f.seq && isClosedChan(head) && !s.cooling()
	}})
	blocks := slotBlocks(f.size)
	wire := func(i int) int { return i*slotBodyHeader + min(i*slotTagBlock, f.size) }
	pos := 0 // Payload offset of the next undelivered chunk.
	read := new(mediaRead)
	var started, headers time.Time
	var readErr error // Only an interrupted body read can resume again after the first retry.
	var staleMedia bool
	var first int // Requested block containing pos, or the last block if only EOF is missing.
	read.consume = func(resp *http.Response) error {
		headers = time.Now()
		from := first
		if resp.StatusCode == http.StatusOK {
			from = 0
		} else if resp.StatusCode != http.StatusPartialContent || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", wire(from), wire(blocks)-1, wire(blocks)) {
			staleMedia = resp.StatusCode == http.StatusPartialContent
			return fmt.Errorf("unexpected Drive media response: HTTP %d, Content-Range %q", resp.StatusCode, resp.Header.Get("Content-Range"))
		}
		length := wire(blocks) - wire(from)
		if resp.ContentLength >= 0 && resp.ContentLength != int64(length) {
			staleMedia = true
			return errors.New("unexpected Drive media length")
		}
		var tag [slotBodyHeader]byte
		for block, at := from, from*slotTagBlock; block < blocks; block++ {
			if _, readErr = io.ReadFull(resp.Body, tag[:]); readErr != nil {
				return readErr
			}
			if seq := int64(binary.BigEndian.Uint64(tag[:])); seq != f.seq {
				staleMedia = block == from && seq >= 0 && seq < f.seq
				return errDriveRange
			}
			for end := min(at+slotTagBlock, f.size); at < end; {
				size := slotReadChunk
				if at == 0 { // Expose the earliest bytes without waiting for 32 KiB.
					size = 4 << 10
				}
				b := make([]byte, min(size, end-at))
				if _, readErr = io.ReadFull(resp.Body, b); readErr != nil {
					return readErr
				}
				if at == pos {
					out <- b
					pos += len(b)
					received(len(b))
				}
				at += len(b)
			}
			read.progress(wire(block+1) - wire(block))
		}
		if _, readErr = io.ReadFull(resp.Body, tag[:1]); readErr != io.EOF {
			return errors.New("Drive media did not end at the declared length").Base(readErr)
		}
		errors.LogDebug(ctx, "xdrive span seq ", f.seq, " blocks ", from, "-", blocks, " status ", resp.StatusCode, " bytes ", length, " headers ", headers.Sub(started), " body ", time.Since(headers))
		return nil
	}
	for attempt, previousStart := 1, -1; attempt == 1 || sleepContext(ctx, driveInitialBackoff) == nil; attempt++ {
		before := pos
		started, headers, readErr, staleMedia = time.Now(), time.Time{}, nil, false
		first = min(pos/slotTagBlock, blocks-1)
		read.byteRange, read.size = "", wire(blocks)-wire(first)
		if first != 0 {
			read.byteRange = fmt.Sprintf("bytes=%d-%d", wire(first), wire(blocks)-1)
		}
		_, err := s.getMedia(context.WithValue(ctx, mediaReadKey{}, read), id, 0)
		firstRetry := attempt == 1 && (!headers.IsZero() || err == errNotFound || err == errDriveRange)
		progressRetry := attempt < driveMaxAttempts && readErr != nil && pos > previousStart
		if pos > before {
			read.visibilityReads = 0
		}
		// The requested range can also be absent in an older, shorter generation.
		visibilityRetry := staleMedia || headers.IsZero() && err == errDriveRange
		if visibilityRetry {
			read.visibilityReads = max(1, read.visibilityReads)
			visibilityRetry = read.visibilityReads < driveMediaVisibilityAttempts
		}
		if err == nil || ctx.Err() != nil || !firstRetry && !progressRetry && !visibilityRetry {
			return err
		}
		previousStart = before // Two consecutive attempts must not both end at this offset.
		errors.LogDebug(ctx, "xdrive span retry seq ", f.seq, " blocks ", first, "-", blocks, " emitted ", pos, " elapsed ", time.Since(started), " err ", err)
		ctx = context.WithValue(ctx, spanRescueKey{}, spanRescue{}) // Never shorten the resume.
	}
	return ctx.Err()
}

func (s *driveStorage) takeIDs(ctx context.Context, depth int) ([]string, error) {
	count := 2*(depth+1) + 1 // Two slot tables, one watermark per direction, and the announcement.
	var batch struct{ IDs []string }
	target := fmt.Sprintf("%s/generateIds?count=%d&space=%s&fields=ids", filesURL, count, s.space)
	if err := s.getJSON(ctx, target, 256<<10, &batch, nil); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, count)
	for _, id := range batch.IDs {
		if slotIDPattern.MatchString(id) {
			seen[id] = true
		}
	}
	if len(batch.IDs) != count || len(seen) != count {
		return nil, errors.New("invalid Drive ID batch")
	}
	return batch.IDs, ctx.Err()
}

// The listener lists two directories and collects one announcement or stream namespace.
func (s *driveStorage) lookup(ctx context.Context, path string, cleanup bool) (map[string]Entry, error) {
	dir, leaf, hasLeaf := strings.Cut(path, "/")
	validDir := dir == sessionsDir || dir == streamsDir
	if !validDir || hasLeaf != cleanup || cleanup && (leaf == "" || strings.ContainsAny(leaf, "/"+flatSeparator)) {
		return nil, errDriveScope
	}
	flat, quote := flatten(path), driveQueryEscapes.Replace
	prefix := flat + flatSeparator
	query, children := "name = '"+quote(flat)+"'", "name contains '"+quote(prefix)+"'"
	switch {
	case !cleanup:
		query = children
	case dir == streamsDir:
		query += " or " + children
	}
	fields := "id,name,mimeType"
	listedParents := path == sessionsDir && s.space == "appDataFolder"
	if path == sessionsDir {
		fields += ",description,createdTime"
	}
	if listedParents {
		fields += ",parents"
	}
	q := url.Values{
		"q":      {"'" + quote(s.folder) + "' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder' and (" + query + ")"},
		"fields": {"nextPageToken,incompleteSearch,files(" + fields + ")"}, "pageSize": {"1000"}, "spaces": {s.space},
		"supportsAllDrives": {"true"}, "includeItemsFromAllDrives": {"true"},
	}
	entries, seen := make(map[string]Entry), make(map[string]bool)
	for {
		var clock driveClock
		var page struct {
			Files            []driveFile
			NextPageToken    string
			IncompleteSearch bool
		}
		switch err := s.getJSON(ctx, filesURL+"?"+q.Encode(), 32<<20, &page, &clock); {
		case err != nil:
			return nil, err
		case page.IncompleteSearch || seen[page.NextPageToken]:
			return nil, errors.New("incomplete or repeated Drive listing page")
		case path == sessionsDir && len(page.Files) != 0 && clock.served.IsZero():
			return nil, errors.New("missing Drive listing date")
		}
		for _, f := range page.Files {
			rest, under := strings.CutPrefix(f.Name, prefix)
			switch {
			case !f.regular() || f.Trashed:
			case cleanup && (f.Name == flat || dir == streamsDir && under):
				if f.ID == "" {
					return nil, errors.New("missing Drive file ID in cleanup listing")
				}
				if dir == sessionsDir && len(entries) != 0 {
					return nil, errors.New("multiple Drive files have the requested name")
				}
				entries[f.ID] = Entry{} // Cleanup uses physical IDs, including duplicate stream names.
			case path == streamsDir && under && f.ID != "":
				name, _, _ := strings.Cut(rest, flatSeparator)
				entries[name] = Entry{Name: name}
			case path == sessionsDir && under && !strings.Contains(rest, flatSeparator):
				created, err := time.Parse(time.RFC3339Nano, f.CreatedTime)
				if _, duplicate := entries[rest]; duplicate || err != nil || f.ID == "" {
					entries[rest] = Entry{} // Keep the name ineligible on subsequent pages.
					continue
				}
				created = clock.observed.Add(-max(0, clock.served.Sub(created)))
				entry := Entry{Name: rest, created: created, driveID: f.ID, driveDescription: f.Description}
				if listedParents && len(f.Parents) == 1 {
					id := f.Parents[0] // Drive already scoped the listing to the parent in appDataFolder.
					if id != "appDataFolder" && id != "root" && slotIDPattern.MatchString(id) {
						entry.driveParentID = id
					}
				}
				entries[rest] = entry
			}
		}
		if page.NextPageToken == "" {
			return entries, nil
		}
		seen[page.NextPageToken] = true
		q.Set("pageToken", page.NextPageToken)
	}
}

func (s *driveStorage) List(ctx context.Context, dir string) ([]Entry, error) {
	entries, err := s.lookup(ctx, dir, false)
	maps.DeleteFunc(entries, func(_ string, e Entry) bool { return e.Name == "" })
	return slices.Collect(maps.Values(entries)), err
}

func (s *driveStorage) readRing(ctx context.Context, session string, e Entry) (*ring, error) {
	data, err := base64.StdEncoding.DecodeString(e.driveDescription)
	if e.driveDescription == "" {
		data, err = s.getMedia(ctx, e.driveID, driveMaxAnnounce)
	} else if err != nil {
		return nil, errInvalidAnnouncement
	}
	if err != nil {
		return nil, err
	}
	r := decodeRing(data, session, &s.unchecked)
	if r == nil {
		return nil, errInvalidAnnouncement
	}
	s.boundFolder = s.folder
	if s.folder == "root" || s.folder == "appDataFolder" { // First-use scope checks need the canonical ID.
		if s.space == "appDataFolder" && e.driveParentID != "" {
			s.boundFolder = e.driveParentID
		} else {
			folder, err := s.readFile(ctx, s.folder, "id")
			if err != nil || folder.ID == "" {
				return nil, cmp.Or[error](err, errDriveScope)
			}
			s.boundFolder = folder.ID
		}
	}
	return r, nil
}

// Create the last downlink slot once, using its allocated ID as the admission fence.
// It stays empty until the writer reaches it. An old LIST cannot authorize another create.
func (s *driveStorage) claimAnnouncement(ctx context.Context, table *slotTable, owner string) error {
	last := len(table.Slots) - 1
	file := driveFile{Properties: map[string]string{driveAdmissionProperty: owner}}
	if err := s.writeFile(ctx, table.Slots[last], table.name+"/s"+strconv.Itoa(last), file, nil, nil, nil); err != nil {
		return err
	}
	table.claimed = true
	return nil
}

func (s *driveStorage) Delete(ctx context.Context, name string) error {
	ids, err := s.lookup(ctx, name, true)
	if err != nil {
		return err
	}
	for id := range ids {
		if err := s.deleteFile(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (s *driveStorage) deleteFile(ctx context.Context, id string) error {
	if err := s.pace(ctx, &s.nextDelete, 200*time.Millisecond); err != nil { // Cleanup has its own pacing clock.
		return err
	}
	target := filesURL + "/" + url.PathEscape(id) + "?supportsAllDrives=true"
	_, err := s.request(ctx, metadataLane, http.MethodDelete, target, "", nil, 4096, nil)
	if err == errNotFound {
		return nil
	}
	return err
}
