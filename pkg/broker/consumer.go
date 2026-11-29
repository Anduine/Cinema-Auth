package broker

import "context"

type SubscriptionConfig struct {
	QueueName     string
	Exchange      string
	RoutingKey    string
	DeadLetterEx  string // Имя DLX для битых сообщений
	PrefetchCount int    // Сколько сообщений брать в буфер воркера (QoS)
	AutoAck       bool
}

type Consumer interface {
	Subscribe(ctx context.Context, cfg SubscriptionConfig, handler HandlerFunc) error
	Close() error
}
