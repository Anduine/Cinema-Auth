package broker

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

type ProduceOptions struct {
	Exchange    string
	RoutingKey  string
	MessageID   string // Если пусто — генерируется UUID для идемпотентности
	Headers     map[string]any
	ContentType string
	Delay       time.Duration // Опционально для отложенной отправки (через x-delayed-message)
}

type Producer interface {
	Publish(ctx context.Context, opts ProduceOptions, payload any) error
	PublishRaw(ctx context.Context, opts ProduceOptions, body []byte) error
	Close() error
}

func PreparePayload(opts *ProduceOptions, payload any) ([]byte, error) {
	if opts.MessageID == "" {
		opts.MessageID = uuid.NewString()
	}
	if opts.ContentType == "" {
		opts.ContentType = "application/json"
	}
	return json.Marshal(payload)
}
