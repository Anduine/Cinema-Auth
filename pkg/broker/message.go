package broker

import "context"

type Message interface {
	ID() string
	RoutingKey() string
	Body() []byte
	Headers() map[string]any
	Ack() error
	Nack(requeue bool) error
}

type HandlerFunc func(ctx context.Context, msg Message) error
