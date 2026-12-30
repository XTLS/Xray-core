package xdrive

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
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

	"golang.org/x/net/http2"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/transport/internet"
)

const (
	flatSeparator                = "~"
	driveInlineLimit             = 12 << 10 // Announcement JSON before Base64 (16,384 characters).
	driveMaxAnnounce             = 1 << 20
	driveMaxInflight             = 64
	driveTimeout                 = time.Minute
	driveReconnectGrace          = 45 * time.Second
	driveNonUploadRequestSpacing = time.Second / 80
	filesURL                     = "https://www.googleapis.com/drive/v3/files"
	uploadURL                    = "https://www.googleapis.com/upload/drive/v3/files"
)

// Bound publication so the listener knows how long to retain the announcement.
const driveAnnouncementTimeout = driveTimeout + driveReconnectGrace

const (
	driveMediaVisibilityAttempts = 2 // First stale response and one retry.
	driveSpanRescueInterval      = 5 * time.Second
)

const driveAdmissionProperty = "xdriveAccepted"

var errAnnouncementClaimed = errors.New("Drive announcement already claimed")

type (
	headKey       struct{}
	mediaReadKey  struct{}
	spanRescueKey struct{}
)

type metadataRoute uint8

const (
	priorityMetadata  metadataRoute = iota
	alternateMetadata               // One head GET on the ordinary HTTP connection.
	watermarkPoll                   // The poller owns retry and selection of the other file.
)

type onOrdinaryPermitQueuedKey struct{} // Notify the write owner when an ordinary mutation must queue.

type spanRescue struct {
	promotion context.Context // Canceled when this slot becomes the head.
	eligible  func() bool
}

type mediaRead struct {
	generation int64
	head       <-chan struct{}
	lane       *connLane
	skipLane   bool // The last GET stalled on this lane.
	byteRange  string
	consume    func(*http.Response) error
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

type drivePacer struct {
	turn chan struct{} // FIFO admission. Only its holder waits for the clock.
	next time.Time     // guarded by driveShared.mu
}

func newDrivePacer() drivePacer {
	return drivePacer{turn: make(chan struct{}, 1)}
}

type driveShared struct {
	folder, space, tokenForm string
	tokenClient              *http.Client
	pools                    [laneCount]*connPool
	permits                  [laneCount]chan struct{}
	headMedia                chan struct{} // reserved HTTP permits, same media pool
	receive                  *slotReceivePool
	mu                       sync.Mutex
	oauth                    atomic.Pointer[driveToken]
	quotaCooldownUntil       time.Time
	requestPace, deletePace  drivePacer
	quotaBackoff             time.Duration
	tokenLock                chan struct{}
}

func newDriveStorage(settings *internet.MemoryStreamConfig, config *Config) (*driveStorage, error) {
	if config.RemoteFolder == "" || len(config.Secrets) != 3 || slices.Contains(config.Secrets, "") {
		return nil, errors.New("Drive requires a folder ID, client ID, client secret and refresh token")
	}
	hosts := new(sync.Map)
	transport := func(ctx context.Context) *serviceTransport {
		return newServiceTransport(ctx, hosts, settings, driveTimeout, driveMaxInflight)
	}
	mediaConns := cmp.Or(max(config.Xmux.GetMaxConnections().GetTo(), 0), 4)
	s := &driveStorage{driveShared: &driveShared{
		folder: config.RemoteFolder, space: "drive",
		tokenForm: url.Values{
			"client_id": {config.Secrets[0]}, "client_secret": {config.Secrets[1]},
			"refresh_token": {config.Secrets[2]}, "grant_type": {"refresh_token"},
		}.Encode(),
		tokenLock:   make(chan struct{}, 1),
		headMedia:   make(chan struct{}, min(4, mediaConns)),
		requestPace: newDrivePacer(),
		deletePace:  newDrivePacer(),
	}}
	if s.folder == "appDataFolder" {
		s.space = s.folder
	}
	for i, limit := range [laneCount]int{48, 8, min(driveMaxInflight, 4*int(mediaConns))} {
		s.pools[i] = newConnPool(config.Xmux, [laneCount]int32{0, 0, mediaConns}[i], func(ctx context.Context) *serviceTransport {
			t := transport(ctx)
			if i == int(mediaLane) {
				configureDriveMediaHealth(t)
			}
			return t
		})
		s.permits[i] = make(chan struct{}, limit)
	}
	s.receive = newSlotReceivePool(cap(s.permits[mediaLane]))
	// Root-owned, independent of session leases.
	s.tokenClient = &http.Client{Transport: transport(s.pools[metadataLane].ctx), Timeout: 30 * time.Second, CheckRedirect: driveRedirect}
	return s.openClients(), nil
}

func configureDriveMediaHealth(service *serviceTransport) {
	transport, ok := service.secure.(*browserH2)
	if !ok || transport.h2.HTTP2.SendPingTimeout <= 0 {
		return
	}
	h2 := *transport.h2.HTTP2
	transport.h2.IdleConnTimeout = min(transport.h2.IdleConnTimeout, h2.SendPingTimeout+h2.PingTimeout)
	// PING shares the HTTP/2 writer with uploads. Let the request
	// watchdog bound an upload that makes no progress.
	h2.PingTimeout = service.stall
	transport.h2.HTTP2 = &h2

	// A remembered HTTP/1 host may negotiate h2 on a later connection.
	// Configure its h2 idle timeout separately from the HTTP/1 connection pool.
	fallback, err := http2.ConfigureTransports(transport.h1)
	if err != nil {
		errors.LogWarningInner(service.ctx, err, "failed to configure Drive media HTTP/2 fallback health")
		return
	}
	fallbackConfig := *transport.h1.HTTP2
	fallback.IdleConnTimeout = min(transport.h1.IdleConnTimeout, fallbackConfig.SendPingTimeout+fallbackConfig.PingTimeout)
	fallbackConfig.PingTimeout = service.stall
	transport.h1.HTTP2 = &fallbackConfig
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
	return s.request(ctx, mediaLane, http.MethodGet, filesURL+"/"+url.PathEscape(id)+"?alt=media&supportsAllDrives=true", limit, nil, nil)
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
	if retryableHTTPStatus(status) || status == http.StatusRequestTimeout {
		s.delayRequests(resp.Header) // Honor Retry-After even when the error body is truncated.
		return tokenRetry{errors.New("the token endpoint answered ", status)}
	}

	body, err := readLimited(resp.Body, 1<<20)
	switch {
	case err == errResponseTooLarge:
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

func (s *driveStorage) delayRequests(h http.Header) {
	now := time.Now()
	var retry time.Duration
	if raw := h.Get("Retry-After"); raw != "" && strings.Trim(raw, "0123456789") == "" {
		n, _ := strconv.ParseUint(raw, 10, 64) // overflow saturates before the duration clamp
		retry = time.Duration(min(n, math.MaxInt64/uint64(time.Second))) * time.Second
	} else if until, err := http.ParseTime(raw); err == nil {
		server, _ := http.ParseTime(h.Get("Date"))
		retry = until.Sub(cmp.Or(server, now)) // Prefer Drive's clock to avoid local skew.
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delay := s.quotaCooldownUntil.Sub(now)
	if delay <= 0 {
		if delay < -time.Minute {
			s.quotaBackoff = 0
		}
		s.quotaBackoff = min(30*time.Second, max(2*time.Second, 2*s.quotaBackoff))
		delay = jitter(s.quotaBackoff)
	}
	s.quotaCooldownUntil = now.Add(max(delay, retry))
	errors.LogDebug(context.Background(), "xdrive cooldown ", time.Until(s.quotaCooldownUntil))
}

// Reads and token refreshes share a pacing clock. Cleanup has its own clock.
func (s *driveStorage) pace(ctx context.Context, pacer *drivePacer, interval time.Duration) error {
	if pacer != nil {
		select {
		case pacer.turn <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		defer func() { <-pacer.turn }()
	}

	for {
		s.mu.Lock()
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return err
		}
		now := time.Now()
		var next time.Time
		if pacer != nil {
			next = pacer.next
		}
		if pacer != &s.deletePace && next.Before(s.quotaCooldownUntil) {
			next = s.quotaCooldownUntil
		}
		delay := next.Sub(now)
		if delay <= 0 {
			if pacer != nil {
				pacer.next = now.Add(interval)
			}
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		if err := sleepContext(ctx, delay); err != nil {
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
		for block := range slices.Chunk(data, mediaTagBlockPayloadBytes) {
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
func (s *driveStorage) ensureAccessToken(ctx context.Context) error {
	if cached := s.oauth.Load(); cached != nil && cached.err == nil && time.Now().Before(cached.expires) {
		return nil
	}
	if err := sendUntil(ctx, s.tokenLock, struct{}{}, nil, nil); err != nil {
		return err
	}
	defer func() { <-s.tokenLock }()
	if cached := s.oauth.Load(); cached != nil && (isAuthError(cached.err) || time.Now().Before(cached.expires)) {
		if _, transient := cached.err.(tokenRetry); !transient {
			return cached.err
		}
		if err := sleepContext(ctx, time.Until(cached.expires)); err != nil {
			return err
		}
	}
	if err := s.pace(ctx, &s.requestPace, driveNonUploadRequestSpacing); err != nil {
		return err
	}
	var token driveToken
	if err := s.refreshToken(ctx, &token); err != nil {
		token = driveToken{err: err, expires: time.Now().Add(time.Second)}
	}
	if token.err == nil || ctx.Err() == nil {
		s.oauth.Store(&token)
	}
	return token.err
}

func (s *driveStorage) cooling() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Now().Before(s.quotaCooldownUntil)
}

var (
	errDriveScope     = errors.New("Drive file does not belong to the announced session")
	errDriveRange     = errors.New("Drive range not yet available")
	errInvalidReceipt = errors.New("invalid receiver watermark")
	driveStatusErrs   = map[int]error{http.StatusNotFound: errNotFound, http.StatusRequestedRangeNotSatisfiable: errDriveRange}
)

type driveClock struct{ served, observed time.Time } // Drive and local times at header arrival.

type driveMutation struct {
	admissionCtx      context.Context
	freezeRequestBody func() ([]byte, string, error)
	commitLocalIssue  func(context.Context) error
	mayHaveMutated    bool // An attempt can still have affected the object.
}

type driveMutationUncertain struct{ error }

func (e driveMutationUncertain) Unwrap() error { return e.error }

func (s *driveStorage) request(ctx context.Context, lane driveLane, method, target string, limit int64, clock *driveClock, mutation *driveMutation) (data []byte, err error) {
	route := ctx.Value(headKey{})
	retryRead := method == http.MethodGet && route != watermarkPoll
	stream, _ := ctx.Value(mediaReadKey{}).(*mediaRead)
	if lane == metadataLane && route != nil && method != http.MethodDelete {
		lane = priorityLane
	}
	client := s.clients[lane]
	attempts := requestMaxAttempts
	if route == alternateMetadata {
		// Keep the priority permit, but use the other metadata connection once.
		client, attempts = s.clients[metadataLane], 1
	} else if method == http.MethodDelete {
		attempts = 1 // The collector owns retries and observes the shared cooldown between sweeps.
	}
	var head <-chan struct{}
	var generation any
	if stream != nil {
		head, generation = stream.head, stream.generation
	}
	rescue, slotRead := ctx.Value(spanRescueKey{}).(spanRescue)
	measurement, _ := ctx.Value(receiveGETKey{}).(*receiveGET)
	admit := ctx
	if mutation != nil {
		admit = mutation.admissionCtx
	} else if stream == nil && rescue.promotion != nil {
		admit = rescue.promotion // Keep the actual GET on the session context.
	}
	unauthorized := 0
	var body []byte
	var contentType string
	send := func() (retry bool, requestErr error) {
		if err := s.ensureAccessToken(admit); err != nil {
			_, retry := err.(tokenRetry) // No file request has been sent yet.
			return retry, err
		}
		permits, err := s.acquireRequestPermit(admit, lane, head)
		if err != nil {
			return false, err
		}
		defer func() { <-permits }()
		pacer := &s.requestPace
		if mutation != nil {
			pacer = nil // Honor the cooldown without reserving a paced read.
		}
		if err := s.pace(admit, pacer, driveNonUploadRequestSpacing); err != nil {
			return false, err
		}
		// A sibling may have refreshed this backend while the slot waited.
		token := s.oauth.Load()
		if token == nil || token.err != nil || !time.Now().Before(token.expires) {
			return true, errors.New("Drive access token became stale while queued")
		}
		if mutation != nil && mutation.freezeRequestBody != nil {
			if err := admit.Err(); err != nil {
				return false, err
			}
			body, contentType, err = mutation.freezeRequestBody()
			if err != nil {
				return false, err
			}
			mutation.freezeRequestBody = nil
		}
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			return false, err
		}
		req.Header.Set("Authorization", "Bearer "+token.AccessToken)
		if stream != nil && stream.byteRange != "" {
			req.Header.Set("Range", stream.byteRange)
			req.Header.Set("Accept-Encoding", "identity")
		} else if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		req.GetBody = nil // Reads have no body; never let the transport rewind an upload.
		if err := admit.Err(); err != nil {
			return false, err
		}
		if mutation != nil {
			if issue := mutation.commitLocalIssue; issue != nil {
				if err := issue(admit); err != nil {
					return false, err
				}
				mutation.commitLocalIssue = nil
			}
			mutation.mayHaveMutated = true
		}
		var responseBody io.ReadCloser
		keepMeasurement := false
		if measurement != nil {
			measurement.begin()
		}
		defer func() {
			if measurement != nil && !keepMeasurement {
				measurement.finish()
			}
			if responseBody != nil {
				responseBody.Close()
			}
			// Admission and token refresh never reach this I/O boundary.
			if slotRead && errors.Cause(requestErr) == errStalled {
				if stream != nil {
					stream.skipLane = true
				}
				retry, requestErr = false, errStalled
			}
		}()
		resp, err := client.Do(req)
		if err != nil {
			return retryRead && errors.Cause(err) != errSessionClosed, err
		}
		responseBody = resp.Body
		status := resp.StatusCode
		switch success := status/100 == 2; {
		case success && stream != nil:
			return false, stream.consume(resp)
		case success && method == http.MethodGet && lane == mediaLane && status != http.StatusOK:
			return false, fmt.Errorf("expected HTTP 200 for Drive media announcement, got %d", status)
		case success:
			if clock != nil {
				clock.observed = time.Now()
				clock.served, _ = http.ParseTime(resp.Header.Get("Date"))
			}
			data, err = readLimited(resp.Body, limit)
			if err == nil && measurement != nil {
				measurement.end = time.Now()
				keepMeasurement = true
			}
			// A partial slot description returns to discovery on every lane.
			return retryRead && !slotRead && err != errResponseTooLarge, err
		case status == http.StatusUnauthorized:
			if mutation != nil {
				// RFC 9110 §15.5.2: the origin did not apply this request.
				mutation.mayHaveMutated = false
			}
			s.oauth.CompareAndSwap(token, nil)
			unauthorized++
			if unauthorized == 1 {
				return true, errors.New("Drive rejected the current access token (HTTP 401)")
			}
			return false, authError("401")
		case status == 429 || (status == 503 || method == http.MethodPost && status >= 500 && retryableHTTPStatus(status)) &&
			resp.Header.Get("Retry-After") != "":
			s.delayRequests(resp.Header) // Other lanes must not wait for this error body to finish.
			return retryRead, fmt.Errorf("Drive %s: HTTP %d", method, status)
		}
		if known := driveStatusErrs[status]; known != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
			return false, known
		}
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		if status == http.StatusForbidden && rateLimited(detail) {
			s.delayRequests(resp.Header)
			return retryRead, fmt.Errorf("Drive %s: quota rate limit (HTTP 403)", method)
		}
		err = fmt.Errorf("Drive %s: HTTP %d: %s", method, status, detail)
		if mutation != nil && (status == 400 || status == 413) {
			mutation.mayHaveMutated = false
			return false, refusedPayload{err}
		}
		return retryRead && retryableHTTPStatus(status), err
	}
	for attempt := 1; ; attempt++ {
		retry, err := send()
		if mutation != nil {
			// Only a definitely unsent or rejected attempt may be retried.
			retry = retry && !mutation.mayHaveMutated
			if retry && admit.Err() != nil {
				return data, admit.Err()
			}
		}
		if err == nil || !retry || attempt == attempts || admit.Err() != nil {
			return data, err
		}
		errors.LogDebug(ctx, "xdrive request retry seq ", generation, " method ", method, " attempt ", attempt+1, " err ", err)
		if err := sleepContext(admit, requestRetryDelay(attempt)); err != nil {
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

// Freeze and send one file mutation. IDs come from allocation or a bound ring.
// The caller owns any readback.
func (s *driveStorage) writeFile(ctx, admit context.Context, id, name string, media bool, prepare func(*driveFile) ([]byte, []byte, error), issue func(context.Context) error) error {
	method, path := http.MethodPatch, "/"+url.PathEscape(id)
	if name != "" {
		method, path = http.MethodPost, ""
		name = flatten(name)
	}
	if expected, pending := s.unchecked.Load(id); pending && (name == "" || expected != name) {
		return errDriveScope
	}
	path += "?fields=id&supportsAllDrives=true"
	lane, target := metadataLane, filesURL+path
	if media {
		lane, target = mediaLane, uploadURL+path+"&uploadType=multipart"
	}
	mutation := &driveMutation{admissionCtx: admit, commitLocalIssue: issue}
	mutation.freezeRequestBody = func() ([]byte, string, error) {
		var file driveFile
		payload, tag, err := prepare(&file)
		if err != nil {
			return nil, "", err
		}
		if method == http.MethodPost {
			file.ID, file.Name = id, name
			file.MimeType, file.Parents = "application/octet-stream", []string{s.folder}
		}
		metadata, _ := json.Marshal(file)
		if media {
			body, contentType := multipartBody(metadata, payload, tag)
			return body, contentType, nil
		}
		return metadata, "application/json", nil
	}
	data, err := s.request(ctx, lane, method, target, 4096, nil, mutation)
	if err != nil {
		if mutation.mayHaveMutated {
			return driveMutationUncertain{err}
		}
		return err
	}
	var reply driveFile
	if json.Unmarshal(data, &reply) != nil || reply.ID != id {
		return driveMutationUncertain{errors.New("unexpected Drive file ID in write response")}
	}
	s.unchecked.Delete(id)
	return nil
}

// A single owner can move on only after observing its frozen watermark in Drive.
func (s *driveStorage) watermarkCommitted(ctx context.Context, id, name, description string) bool {
	folder := s.boundFolder
	if folder == "" {
		var err error
		folder, err = s.resolveFolder(ctx)
		if err != nil {
			return false
		}
	}
	file, err := s.readScopedFile(ctx, id, name, folder, ",description")
	if err != nil || file.Description != description {
		return false
	}
	s.unchecked.Delete(id)
	return true
}

// createSessionFile publishes the announcement or claims the session's fence ID.
// Only these files use this create readback path.
func (s *driveStorage) createSessionFile(ctx context.Context, id, name string, f driveFile, payload []byte) error {
	err := s.writeFile(ctx, ctx, id, name, payload != nil, func(file *driveFile) ([]byte, []byte, error) {
		file.Description, file.Properties = f.Description, f.Properties
		return payload, nil, nil
	}, nil)
	unknown, uncertain := err.(driveMutationUncertain)
	if !uncertain {
		return err
	}
	err = unknown.error
	if ctx.Err() != nil {
		return err
	}
	verify, cancel := context.WithTimeout(ctx, driveReconnectGrace)
	defer cancel()
	verify = context.WithValue(verify, headKey{}, priorityMetadata)
	if owner := f.Properties[driveAdmissionProperty]; owner != "" {
		stored, readErr := s.readFile(verify, id, "properties")
		if readErr != nil {
			return fmt.Errorf("%w (claim readback: %v)", err, readErr)
		}
		if stored.Properties[driveAdmissionProperty] != owner {
			return errAnnouncementClaimed
		}
		return nil
	}
	for delay, backoff := time.Duration(0), requestInitialBackoff; sleepContext(verify, delay) == nil; delay, backoff = backoff, min(2*backoff, 2*time.Second) {
		stored, readErr := s.readFile(verify, id, "description")
		match := readErr == nil && stored.Description == f.Description
		if match && payload != nil && f.Description == "" {
			var body []byte
			body, readErr = s.getMedia(verify, id, int64(len(payload)))
			match = readErr == nil && bytes.Equal(body, payload)
		}
		if readErr == nil {
			if match && verify.Err() == nil {
				return nil
			}
			break // An immutable announcement cannot turn into the expected object.
		}
		if readErr == errDriveScope || readErr == errResponseTooLarge || isAuthError(readErr) {
			break
		}
	}
	return err
}

type refusedPayload struct{ error }

func (s *driveStorage) getJSON(ctx context.Context, target string, limit int64, v any, clock *driveClock) error {
	data, err := s.request(ctx, metadataLane, http.MethodGet, target, limit, clock, nil)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func (s *driveStorage) readFile(ctx context.Context, id, fields string) (driveFile, error) {
	if name, pending := s.unchecked.Load(id); pending {
		file, err := s.readScopedFile(ctx, id, name.(string), s.boundFolder, ","+fields)
		if err == nil {
			s.unchecked.Delete(id)
		}
		return file, err
	}
	var f driveFile
	target := filesURL + "/" + url.PathEscape(id) + "?fields=" + fields + "&supportsAllDrives=true"
	err := s.getJSON(ctx, target, 64<<10, &f, nil)
	return f, err
}

func (s *driveStorage) readScopedFile(ctx context.Context, id, name, folder, extraFields string) (driveFile, error) {
	var file driveFile
	target := filesURL + "/" + url.PathEscape(id) + "?fields=id,name,parents,trashed,mimeType" + extraFields + "&supportsAllDrives=true"
	if err := s.getJSON(ctx, target, 64<<10, &file, nil); err != nil {
		return file, err
	}
	if file.ID != id || file.Name != flatten(name) || file.Trashed || !file.regular() || !slices.Contains(file.Parents, folder) {
		return driveFile{}, errDriveScope
	}
	return file, nil
}

func (s *driveStorage) takeIDs(ctx context.Context, depth int) ([]string, error) {
	count := slotRingIDCount(depth)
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

func (s *driveStorage) listAnnouncements(ctx context.Context, omit string) ([]Entry, error) {
	quote := driveQueryEscapes.Replace
	prefix := flatten(sessionsDir) + flatSeparator
	filter := "'" + quote(s.folder) + "' in parents and trashed = false and mimeType != 'application/vnd.google-apps.folder' and (name contains '" + quote(prefix) + "')"
	if omit != "" {
		filter += " and name != '" + quote(prefix+omit) + "'"
	}
	fields := "id,name,mimeType,description,createdTime"
	listedParents := s.space == "appDataFolder"
	if listedParents {
		fields += ",parents"
	}
	q := url.Values{
		"q":      {filter},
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
		case len(page.Files) != 0 && clock.served.IsZero():
			return nil, errors.New("missing Drive listing date")
		}
		for _, f := range page.Files {
			rest, under := strings.CutPrefix(f.Name, prefix)
			if !under || !f.regular() || strings.Contains(rest, flatSeparator) {
				continue
			}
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
		if page.NextPageToken == "" {
			maps.DeleteFunc(entries, func(_ string, e Entry) bool { return e.Name == "" })
			return slices.Collect(maps.Values(entries)), nil
		}
		seen[page.NextPageToken] = true
		q.Set("pageToken", page.NextPageToken)
	}
}

func (s *driveStorage) readRing(ctx context.Context, session string, e Entry) (*ring, error) {
	var data []byte
	var err error
	if e.driveDescription == "" {
		data, err = s.getMedia(ctx, e.driveID, driveMaxAnnounce)
	} else if data, err = base64.StdEncoding.DecodeString(e.driveDescription); err != nil {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r, err := decodeRing(data, session, slotDepth, &s.unchecked)
	if err != nil || r == nil {
		return nil, err
	}
	if s.space == "appDataFolder" && e.driveParentID != "" {
		s.boundFolder = e.driveParentID
	} else {
		s.boundFolder, err = s.resolveFolder(ctx)
		if err != nil {
			return nil, err
		}
	}
	return r, nil
}

func (s *driveStorage) resolveFolder(ctx context.Context) (string, error) {
	if s.folder != "root" && s.folder != "appDataFolder" {
		return s.folder, nil
	}
	file, err := s.readFile(ctx, s.folder, "id")
	if err != nil || file.ID == "" {
		return "", cmp.Or[error](err, errDriveScope)
	}
	return file.ID, nil
}

// Create the last downlink slot once, using its allocated ID as the admission fence.
// It stays empty until the writer reaches it. An old LIST cannot authorize another create.
func (s *driveStorage) claimAnnouncement(ctx context.Context, table *slotTable, owner string) error {
	last := len(table.Slots) - 1
	file := driveFile{Properties: map[string]string{driveAdmissionProperty: owner}}
	if err := s.createSessionFile(ctx, table.Slots[last], table.slotName(last), file, nil); err != nil {
		return err
	}
	table.claimed = true
	return nil
}

func (s *driveStorage) deleteFile(ctx context.Context, id string) error {
	if err := s.pace(ctx, &s.deletePace, 200*time.Millisecond); err != nil {
		return err
	}
	target := filesURL + "/" + url.PathEscape(id) + "?supportsAllDrives=true"
	_, err := s.request(ctx, metadataLane, http.MethodDelete, target, 4096, nil, nil)
	if err == errNotFound {
		return nil
	}
	return err
}

func (s *driveStorage) acquireRequestPermit(ctx context.Context, lane driveLane, head <-chan struct{}) (chan struct{}, error) {
	permits := s.permits[lane]
	held := false
	if queued, _ := ctx.Value(onOrdinaryPermitQueuedKey{}).(func()); queued != nil && ctx.Err() == nil {
		select {
		case permits <- struct{}{}:
			held = true
		default:
			queued()
		}
	}
	for {
		if held || sendUntil(ctx, permits, struct{}{}, head, nil) == nil {
			if ctx.Err() == nil && !isClosedChan(head) {
				return permits, nil
			}
			<-permits
		}
		if err := context.Cause(ctx); err != nil {
			return nil, err
		}
		// Only promotion can interrupt a wait without canceling the request.
		permits, head, held = s.headMedia, nil, false
	}
}
