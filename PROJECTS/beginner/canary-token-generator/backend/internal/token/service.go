/*
©AngelaMos | 2026
service.go

Creates tokens, finds them and deletes them

Create checks the request and the webhook URL, lets the generator make the
artifact, and stores the token last. If the random ID is already taken, it makes
a new ID and a new artifact, up to five times in all. GetByID and GetByLinkID
return nil without an error if there is no such token.

Key exports:
  Service, NewService, ServiceConfig - The service, and what it needs
  ServiceRepository, Registry, MapRegistry - Where tokens and generators are
  ErrValidation, ErrWebhookURLRefused, ErrUnstorableValue - Why Create refuses

Connects to:
  handler.go - calls it and turns its errors into status codes
  dto.go, repository.go - the rules for a request, and the store for tokens
  main.go (canary) - creates it, with Validate() of sender.go (webhook)
*/

package token

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/go-playground/validator/v10"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	tokenIDAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	tokenIDLength   = 12

	metadataDestinationURL = "destination_url"
	metadataIncludeKeys    = "include_keys"

	pgUniqueViolationCode = "23505"
	pgDataExceptionClass  = "22"
	maxTokenIDAttempts    = 5
)

var (
	ErrInvalidMetadata = errors.New(
		"token: metadata must be a JSON object",
	)
	ErrInvalidDestinationURL = errors.New(
		"token: slowredirect requires metadata.destination_url",
	)
	ErrInvalidIncludeKeys = errors.New(
		"token: envfile metadata.include_keys must be a subset of {aws,stripe,github,db}",
	)
	ErrUnknownGeneratorType = errors.New(
		"token: no generator registered for this type",
	)
	ErrGenerateFailed    = errors.New("token: artifact generation failed")
	ErrValidation        = errors.New("token: request validation failed")
	ErrWebhookURLRefused = errors.New("token: webhook url refused")
	ErrUnstorableValue   = errors.New("token: a value cannot be stored")
)

var allowedIncludeKeys = map[string]struct{}{
	"aws": {}, "stripe": {}, "github": {}, "db": {},
}

type ServiceRepository interface {
	Insert(ctx context.Context, t *Token) error
	GetByID(ctx context.Context, id string) (*Token, error)
	GetByLinkID(ctx context.Context, linkID string) (*Token, error)
	DeleteByManageID(ctx context.Context, manageID string) error
	IncrementTriggerCount(ctx context.Context, id string) error
}

type Registry interface {
	Get(t Type) (Generator, bool)
}

type MapRegistry map[Type]Generator

func (m MapRegistry) Get(t Type) (Generator, bool) {
	g, ok := m[t]
	return g, ok
}

type ServiceConfig struct {
	BaseURL         string
	ManageURL       string
	ValidateWebhook func(ctx context.Context, url string) error
}

type Service struct {
	repo            ServiceRepository
	registry        Registry
	validate        *validator.Validate
	validateWebhook func(ctx context.Context, url string) error
	baseURL         string
	manageURL       string
}

func NewService(
	repo ServiceRepository,
	reg Registry,
	cfg ServiceConfig,
) *Service {
	return &Service{
		repo:            repo,
		registry:        reg,
		validate:        validator.New(),
		validateWebhook: cfg.ValidateWebhook,
		baseURL:         strings.TrimRight(cfg.BaseURL, "/"),
		manageURL:       strings.TrimRight(cfg.ManageURL, "/"),
	}
}

func (s *Service) Create(
	ctx context.Context,
	req CreateRequest,
	createdFP, createdIP string,
) (*Token, Artifact, error) {
	req = req.normalized()
	if err := s.validate.Struct(req); err != nil {
		return nil, Artifact{}, fmt.Errorf(
			"%w: %w", ErrValidation, err,
		)
	}
	if err := validateTypeMetadata(req.Type, req.Metadata); err != nil {
		return nil, Artifact{}, err
	}

	gen, ok := s.registry.Get(req.Type)
	if !ok {
		return nil, Artifact{}, fmt.Errorf(
			"%w: %s", ErrUnknownGeneratorType, req.Type,
		)
	}
	if err := s.checkWebhook(ctx, req); err != nil {
		return nil, Artifact{}, err
	}

	manageID := uuid.NewString()
	tok := &Token{
		ManageID:     manageID,
		Type:         req.Type,
		Memo:         req.Memo,
		Filename:     optionalString(req.Filename),
		AlertChannel: req.AlertChannel,
		TelegramBot:  optionalString(req.TelegramBot),
		TelegramChat: optionalString(req.TelegramChat),
		WebhookURL:   optionalString(req.WebhookURL),
		CreatedIP:    createdIP,
		CreatedFP:    createdFP,
		Enabled:      true,
		Metadata:     req.Metadata,
	}

	var (
		art       Artifact
		insertErr error
	)
	for attempt := range maxTokenIDAttempts {
		id, err := generateTokenID()
		if err != nil {
			return nil, Artifact{}, fmt.Errorf(
				"generate id (attempt %d): %w", attempt, err,
			)
		}
		tok.ID = id

		art, err = gen.Generate(ctx, tok, s.baseURL)
		if err != nil {
			return nil, Artifact{}, fmt.Errorf(
				"%w: %w", ErrGenerateFailed, err,
			)
		}

		insertErr = s.repo.Insert(ctx, tok)
		if insertErr == nil {
			return tok, art, nil
		}
		if isDataException(insertErr) {
			return nil, Artifact{}, fmt.Errorf(
				"%w: %w", ErrUnstorableValue, insertErr,
			)
		}
		if !isUniqueViolation(insertErr) {
			return nil, Artifact{}, fmt.Errorf(
				"persist token: %w", insertErr,
			)
		}
	}
	return nil, Artifact{}, fmt.Errorf(
		"persist token after %d id-collision retries: %w",
		maxTokenIDAttempts, insertErr,
	)
}

func (s *Service) checkWebhook(ctx context.Context, req CreateRequest) error {
	if req.AlertChannel != ChannelWebhook || s.validateWebhook == nil {
		return nil
	}
	if err := s.validateWebhook(ctx, req.WebhookURL); err != nil {
		return fmt.Errorf("%w: %w", ErrWebhookURLRefused, err)
	}
	return nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgUniqueViolationCode
}

func isDataException(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) &&
		strings.HasPrefix(pgErr.Code, pgDataExceptionClass)
}

func (s *Service) GetByID(
	ctx context.Context,
	id string,
) (*Token, error) {
	tok, err := s.repo.GetByID(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return tok, nil
}

func (s *Service) GetByLinkID(
	ctx context.Context,
	linkID string,
) (*Token, error) {
	tok, err := s.repo.GetByLinkID(ctx, linkID)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return tok, nil
}

func (s *Service) IncrementTriggerCount(
	ctx context.Context,
	id string,
) error {
	return s.repo.IncrementTriggerCount(ctx, id)
}

func (s *Service) DeleteByManageID(
	ctx context.Context,
	manageID string,
) error {
	return s.repo.DeleteByManageID(ctx, manageID)
}

func (s *Service) TriggerURL(id string) string {
	return s.baseURL + "/c/" + id
}

func (s *Service) ManageURL(manageID string) string {
	return s.manageURL + "/m/" + manageID
}

func (s *Service) Generator(t Type) (Generator, bool) {
	return s.registry.Get(t)
}

func validateTypeMetadata(t Type, metadata json.RawMessage) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(metadata, &fields) != nil {
		return ErrInvalidMetadata
	}
	switch t {
	case TypeSlowRedirect:
		return validateDestinationURL(fields[metadataDestinationURL])
	case TypeEnvfile:
		return validateIncludeKeys(fields[metadataIncludeKeys])
	case TypeWebbug, TypeDocx, TypePDF, TypeKubeconfig, TypeMySQL:
		return nil
	}
	return nil
}

func validateDestinationURL(raw json.RawMessage) error {
	var dest string
	if err := json.Unmarshal(raw, &dest); err != nil {
		return ErrInvalidDestinationURL
	}
	low := strings.ToLower(strings.TrimSpace(dest))
	if !strings.HasPrefix(low, "http://") &&
		!strings.HasPrefix(low, "https://") {
		return ErrInvalidDestinationURL
	}
	return nil
}

func validateIncludeKeys(raw json.RawMessage) error {
	if raw == nil {
		return nil
	}
	var keys []string
	if err := json.Unmarshal(raw, &keys); err != nil {
		return ErrInvalidIncludeKeys
	}
	for _, k := range keys {
		if _, ok := allowedIncludeKeys[k]; !ok {
			return fmt.Errorf("%w: %q", ErrInvalidIncludeKeys, k)
		}
	}
	return nil
}

func generateTokenID() (string, error) {
	out := make([]byte, tokenIDLength)
	bigLen := big.NewInt(int64(len(tokenIDAlphabet)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, bigLen)
		if err != nil {
			return "", fmt.Errorf("rand: %w", err)
		}
		out[i] = tokenIDAlphabet[idx.Int64()]
	}
	return string(out), nil
}

func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
