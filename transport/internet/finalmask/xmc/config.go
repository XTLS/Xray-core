package xmc

import (
	"context"
	"fmt"
	"math"
	"time"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// maxPaddingDelayMilliseconds keeps the millisecond value convertible to a
// time.Duration on every platform.
const maxPaddingDelayMilliseconds = int64(math.MaxInt64 / int64(time.Millisecond))

// MaxLegacyPasswordLength is the longest pre-shared password the login can
// carry. The verify token (4 random bytes) and the password travel together in
// one RSA-1024 PKCS#1 v1.5 block, which holds at most 128-11 bytes.
const MaxLegacyPasswordLength = 128 - 11 - 4

func (c *Config) wrapClientAuth() (*yggdrasilAuth, error) {
	if c.Yggdrasil == nil {
		return nil, nil
	}
	return yggdrasilAuthFor(
		c.Yggdrasil.Api,
		c.Yggdrasil.Username,
		c.Yggdrasil.Password,
		c.Yggdrasil.Player,
	)
}

// gameVersion resolves an explicitly configured protocol row. A configured
// value has to be a known row, because a guessed packet id breaks the login in a
// way that looks like a network failure.
func (c *Config) gameVersion() (protocolVersion, error) {
	if err := ValidateProtocolVersion(c.ProtocolVersion); err != nil {
		return protocolVersion{}, err
	}
	if c.ProtocolVersion == 0 {
		return latestProtocolVersion, nil
	}
	version, _ := protocolVersionByNumber(Varint(c.ProtocolVersion))
	return version, nil
}

// clientProtocol resolves the row the client advertises in its handshake. A
// configured protocol_version is used as-is; zero asks the peer for its status,
// because a vanilla server rejects a client that names another version, and the
// status response carries the version its login expects.
//
// The probe is cached per destination, so a normal connection pays it once in a
// while rather than on every dial. A peer that does not answer status (or is
// behind another transport) falls back to the newest row, which is what a
// client of the newest release sends.
func (c *Config) clientProtocol(ctx context.Context, dest *net.Destination, dialer *internet.MaskDialer) (protocolVersion, error) {
	if err := ValidateProtocolVersion(c.ProtocolVersion); err != nil {
		return protocolVersion{}, err
	}
	if c.ProtocolVersion != 0 {
		return c.gameVersion()
	}

	number, name, err := detectProtocolVersion(ctx, dest, c.Hostname, dialer)
	if err != nil {
		if ctx.Err() != nil {
			return protocolVersion{}, ctx.Err()
		}
		errors.LogWarning(ctx, "XMC: cannot detect the peer's protocol version (", err, "), advertising ", latestProtocolVersion.name, " (", latestProtocolVersion.number, "); set protocolVersion to pin it")
		return latestProtocolVersion, nil
	}
	version, ok := protocolVersionByNumber(number)
	if !ok {
		return protocolVersion{}, fmt.Errorf("the peer reports Minecraft %q (protocol %d), which is not in the supported table (%s); set protocolVersion to override the detection", name, number, protocolVersionRange())
	}
	return version, nil
}

func (c *Config) WrapConnClient(ctx context.Context, conn net.Conn, dest *net.Destination, dialer *internet.MaskDialer) (net.Conn, error) {
	profiles, err := profilesFromConfig(c.Profiles)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	paddingSchedule, err := c.paddingSchedule(true)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	dataChannel, paddingChannel, err := c.ChannelIDs()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	protocol, err := c.clientProtocol(ctx, dest, dialer)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	auth, err := c.wrapClientAuth()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	if auth == nil && len(profiles) == 0 {
		return nil, fmt.Errorf("minecraft finalmask: empty profiles")
	}

	// In Yggdrasil mode the server key is authenticated by the session hash
	// handshake, so the client accepts the key sent in Encryption Request
	// instead of pinning a configured one.
	var rsaPublicKey []byte
	if auth == nil {
		rsaPublicKey = c.RsaPublicKey
	}

	cc, err := newClientConn(ctx, dialer.Owner(), conn, protocol, profiles, c.Password, rsaPublicKey, c.Hostname, paddingSchedule, auth, dataChannel, paddingChannel)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	return cc, nil
}

func (c *Config) WrapConnServer(ctx context.Context, conn net.Conn) (net.Conn, error) {
	profiles, err := profilesFromConfig(c.Profiles)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	paddingSchedule, err := c.paddingSchedule(false)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}
	dataChannel, paddingChannel, err := c.ChannelIDs()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	var (
		verifier       *yggdrasilVerifier
		yggdrasilAllow map[UUID]string
	)
	if c.Yggdrasil != nil {
		verifier, err = yggdrasilVerifierFor(c.Yggdrasil.Api)
		if err != nil {
			return nil, fmt.Errorf("minecraft finalmask: %w", err)
		}
		yggdrasilAllow, err = yggdrasilAllowFromConfig(c.Yggdrasil.Allow)
		if err != nil {
			return nil, fmt.Errorf("minecraft finalmask: %w", err)
		}
	}
	if verifier == nil && len(profiles) == 0 {
		return nil, fmt.Errorf("minecraft finalmask: empty profiles")
	}

	// The server presents one release: its status reports it and its login
	// rejects every other protocol version, exactly like the vanilla server it
	// imitates. Zero selects the newest row.
	protocol, err := c.gameVersion()
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	cc, err := wrapConnServer(ctx, conn, protocol, profiles, c.Password, c.RsaPrivateKey, c.RsaPublicKey, paddingSchedule, verifier, yggdrasilAllow, dataChannel, paddingChannel)
	if err != nil {
		return nil, fmt.Errorf("minecraft finalmask: %w", err)
	}

	return cc, nil
}

// ValidatePadding checks the configured startup turns (including their bounds)
// without selecting a built-in preset.
func (c *Config) ValidatePadding() error {
	if c.NoPadding {
		if len(c.Paddings) != 0 {
			return fmt.Errorf("padding is disabled and configured at the same time")
		}
		return nil
	}
	_, err := paddingScheduleFromConfig(c.Paddings)
	return err
}

// paddingSchedule selects the padding turns for one connection. An explicit
// empty configuration disables padding; an absent one keeps the built-in
// preset.
//
// A configured list is the complete schedule, not a replacement for its startup
// part: the built-in preset also carries a Play-state join tail, and that tail
// runs only with the preset. A user who captured their own login decides the
// whole shape, including whether it has a tail.
func (c *Config) paddingSchedule(isClient bool) ([]paddingTurn, error) {
	if c.NoPadding {
		if len(c.Paddings) != 0 {
			return nil, fmt.Errorf("padding is disabled and configured at the same time")
		}
		return nil, nil
	}
	if len(c.Paddings) > 0 {
		return paddingScheduleFromConfig(c.Paddings)
	}
	if isClient {
		return newClientPaddingSchedule2612()
	}
	return newServerPaddingSchedule2612()
}

// paddingScheduleFromConfig builds the complete schedule from a configured list.
// The list replaces the preset entirely, including its Play-state join tail.
func paddingScheduleFromConfig(paddings []*Padding) ([]paddingTurn, error) {
	if len(paddings) == 0 {
		return nil, nil
	}
	if len(paddings) > maxPaddingTurns {
		return nil, fmt.Errorf("too many padding turns: %d (at most %d)", len(paddings), maxPaddingTurns)
	}
	var totalLength, totalDelayMilliseconds int64
	schedule := make([]paddingTurn, len(paddings))
	for i, turn := range paddings {
		if turn == nil || turn.LengthMin < 1 || turn.LengthMax < turn.LengthMin || turn.LengthMax > maxPaddingTurnLength {
			return nil, fmt.Errorf("invalid padding length range at turn %d", i)
		}
		if turn.DelayMin < 0 || turn.DelayMax < turn.DelayMin {
			return nil, fmt.Errorf("invalid padding delay range %d-%d at turn %d (must be non-negative and ordered)", turn.DelayMin, turn.DelayMax, i)
		}
		if turn.DelayMax > maxPaddingDelayMilliseconds {
			return nil, fmt.Errorf("padding delay range %d-%d at turn %d is too large", turn.DelayMin, turn.DelayMax, i)
		}
		totalLength += turn.LengthMax
		if totalLength > maxPaddingTotalLength {
			return nil, fmt.Errorf("padding turns are longer than %d bytes in total", maxPaddingTotalLength)
		}
		totalDelayMilliseconds += turn.DelayMax
		if totalDelayMilliseconds > int64(maxPaddingScheduleDelay/time.Millisecond) {
			return nil, fmt.Errorf("padding pauses are longer than %s in total", maxPaddingScheduleDelay)
		}
		var direction paddingDirection
		switch turn.Direction {
		case 1:
			direction = paddingClientToServer
		case 2:
			direction = paddingServerToClient
		default:
			return nil, fmt.Errorf("invalid padding direction %d at turn %d (1=client-to-server, 2=server-to-client)", turn.Direction, i)
		}
		schedule[i] = paddingTurn{
			direction: direction,
			minLength: int(turn.LengthMin),
			maxLength: int(turn.LengthMax),
			delay: paddingDelayRange{
				min: time.Duration(turn.DelayMin) * time.Millisecond,
				max: time.Duration(turn.DelayMax) * time.Millisecond,
			},
		}
	}
	// The first turn includes the two-byte Login Acknowledged packet.
	if err := validatePaddingSchedule(schedule, 2); err != nil {
		return nil, err
	}
	return schedule, nil
}

type Profile struct {
	// Resolve the UUID from https://api.mojang.com/users/profiles/minecraft/{username}.
	Username string `json:"username,omitempty"`
	Uuid     []byte `json:"uuid,omitempty"`
	// Copy the signed textures property returned by
	// https://sessionserver.mojang.com/session/minecraft/profile/{uuid}?unsigned=false.
	TexturesValue     string `json:"texturesValue,omitempty"`
	TexturesSignature string `json:"texturesSignature,omitempty"`
}

type YggdrasilAllow struct {
	// Player UUID, with or without hyphens. It is normalized and is the only
	// field compared.
	Uuid []byte `json:"uuid,omitempty"`
	// Player name, for logs and readability only. It is never matched.
	Name string `json:"name,omitempty"`
}

func (x *YggdrasilAllow) GetUuid() []byte {
	if x != nil {
		return x.Uuid
	}
	return nil
}

func (x *YggdrasilAllow) GetName() string {
	if x != nil {
		return x.Name
	}
	return ""
}

type Yggdrasil struct {
	// API root of a third-party Yggdrasil API server, for example
	// https://skin.example.com/api/yggdrasil. The client logs in to this API
	// and joins the session with the server's actual public key, while the
	// server verifies players through
	// sessionserver/session/minecraft/hasJoined. The API's
	// signaturePublickey is used to verify the signed textures property.
	Api string `json:"api,omitempty"`
	// Account used by the client to authenticate with the API. Usually an
	// email address, depending on the API implementation.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Optional player name. Required when the account owns several players.
	Player string `json:"player,omitempty"`
	// UUID allow list, like vanilla's whitelist.json.
	Allow []*YggdrasilAllow `json:"allow,omitempty"`
}

func (x *Yggdrasil) GetAllow() []*YggdrasilAllow {
	if x != nil {
		return x.Allow
	}
	return nil
}

type Config struct {
	// Legacy mode only: seeds the derived RSA key pair and is the pre-shared
	// password checked during login. Ignored in Yggdrasil mode, where the RSA
	// key pair is generated randomly and players are authenticated through the
	// Yggdrasil API.
	Password      string     `json:"password,omitempty"`
	RsaPrivateKey []byte     `json:"rsaPrivateKey,omitempty"`
	RsaPublicKey  []byte     `json:"rsaPublicKey,omitempty"`
	Hostname      string     `json:"hostname,omitempty"`
	Profiles      []*Profile `json:"profiles,omitempty"`
	// Padding turns. Empty uses the built-in preset, unless NoPadding is set.
	// A configured list is the complete schedule and replaces the preset
	// entirely: the preset's Play-state join tail runs only with the preset.
	Paddings []*Padding `json:"paddings,omitempty"`
	// Optional third-party Yggdrasil login.
	Yggdrasil *Yggdrasil `json:"yggdrasil,omitempty"`
	// Disables startup padding. The configuration sets this for an explicit
	// empty "paddings" array.
	NoPadding bool `json:"noPadding,omitempty"`
	// Custom payload channel that carries the tunnel byte stream, and the one
	// that carries startup padding. Both ends must use the same pair; empty
	// keeps the built-in default. Both are namespace:path resource locations,
	// so vanilla's "minecraft" namespace is rejected: those ids belong to the
	// game, and reusing one would collide with a vanilla payload.
	DataChannel    string `json:"dataChannel,omitempty"`
	PaddingChannel string `json:"paddingChannel,omitempty"`
	// Minecraft release the client advertises in its handshake, as a network
	// protocol number (for example 777 for 26.3). Zero probes the peer: the
	// client asks for its status and advertises the protocol the peer reports,
	// falling back to the newest version the mask knows when the peer does not
	// answer (the probe result is cached per destination). Set it to skip the
	// probe or to pin a version; the server always follows the version the
	// client names.
	ProtocolVersion uint32 `json:"protocolVersion,omitempty"`
}

type Padding struct {
	LengthMin int64 `json:"lengthMin,omitempty"`
	LengthMax int64 `json:"lengthMax,omitempty"`
	// 1 = client to server, 2 = server to client
	Direction int32 `json:"direction,omitempty"`
	// Millisecond pause that leads into this turn: it sits between the previous
	// padding turn (or Login Acknowledged, for the first turn) and this turn's
	// bytes, so a captured gap is written on the turn that follows it. The side
	// that sends the turn waits for a uniformly selected value in
	// [delay_min, delay_max]; the peer spends exactly delay_min at the same
	// place, so only the sending side jitters: use delay_min == delay_max to
	// reproduce a captured gap. Nothing pauses after the last turn. Zero means
	// no pause.
	DelayMin int64 `json:"delayMin,omitempty"`
	DelayMax int64 `json:"delayMax,omitempty"`
}
