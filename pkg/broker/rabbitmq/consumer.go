package rabbitmq

import (
	"context"
	"fmt"
	"log/slog"

	"auth-service/pkg/broker"

	amqp "github.com/rabbitmq/amqp091-go"
)

type Consumer struct {
	url  string
	conn *amqp.Connection
}

func NewConsumer(url string) *Consumer {
	return &Consumer{url: url}
}

// Subscribe and listen to messages in workloop
func (s *Consumer) Subscribe(ctx context.Context, cfg broker.SubscriptionConfig, handler broker.HandlerFunc) error {
	conn, err := amqp.Dial(s.url)
	if err != nil {
		return fmt.Errorf("Не вдалося підключитися до RabbitMQ: %w", err)
	}
	s.conn = conn

	ch, err := conn.Channel()
	if err != nil {
		return fmt.Errorf("Не вдалося відкрити канал RabbitMQ: %w", err)
	}

	prefetch := cfg.PrefetchCount
	if prefetch <= 0 {
		prefetch = 10
	}
	if err := ch.Qos(prefetch, 0, false); err != nil {
		return fmt.Errorf("Не вдалося оголосити чергу: %w", err)
	}

	if err := s.setupTopology(ch, cfg); err != nil {
		return err
	}

	deliveries, err := ch.ConsumeWithContext(
		ctx,
		cfg.QueueName,
		"",          // consumer tag
		cfg.AutoAck, // auto-ack
		false,       // exclusive
		false,       // no-local
		false,       // no-wait
		nil,
	)
	if err != nil {
		return fmt.Errorf("Не вдалося розпочати прийом: %w", err)
	}

	go s.workerLoop(ctx, deliveries, handler)

	slog.Info("Успішне підключення до RabbitMQ")

	return nil
}

func (s *Consumer) workerLoop(ctx context.Context, deliveries <-chan amqp.Delivery, handler broker.HandlerFunc) {
	for {
		select {
		case <-ctx.Done():
			slog.Info("subscriber context cancelled, stopping worker")
			return
		case d, ok := <-deliveries:
			if !ok {
				slog.Warn("deliveries channel closed")
				return
			}

			msg := &amqpMessage{delivery: d}

			// Вызов бизнес-хендлера с контекстом
			err := handler(ctx, msg)
			if err != nil {
				slog.Error("failed to process message", "msg_id", msg.ID(), "err", err)
				// При критической ошибке НЕ возвращаем в очередь (requeue = false),
				// чтобы сообщение ушло в Dead Letter Queue (DLQ), а не зацикливало воркер
				_ = msg.Nack(false)
				continue
			}

			_ = msg.Ack()
		}
	}
}

func (s *Consumer) setupTopology(ch *amqp.Channel, cfg broker.SubscriptionConfig) error {
	if cfg.Exchange != "" {
		if err := ch.ExchangeDeclare(cfg.Exchange, "topic", true, false, false, false, nil); err != nil {
			return err
		}
	}

	args := amqp.Table{}
	if cfg.DeadLetterEx != "" {
		args["x-dead-letter-exchange"] = cfg.DeadLetterEx
	}

	q, err := ch.QueueDeclare(cfg.QueueName, true, false, false, false, args)
	if err != nil {
		return err
	}

	if cfg.Exchange != "" && cfg.RoutingKey != "" {
		if err := ch.QueueBind(q.Name, cfg.RoutingKey, cfg.Exchange, false, nil); err != nil {
			return err
		}
	}

	return nil
}

func (s *Consumer) Close() error {
	if s.conn != nil && !s.conn.IsClosed() {
		return s.conn.Close()
	}
	return nil
}
