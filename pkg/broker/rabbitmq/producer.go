package rabbitmq

import (
	"context"
	"fmt"
	"sync"
	"time"

	"auth-service/pkg/broker"

	amqp "github.com/rabbitmq/amqp091-go"
)

type Producer struct {
	connManager *ConnectionManager
	mu          sync.Mutex
	ch          *amqp.Channel
	confirms    <-chan amqp.Confirmation
	publishMu   sync.Mutex // сериализует publish и ожидание подтверждения
}

func NewProducer(cm *ConnectionManager) *Producer {
	return &Producer{connManager: cm}
}

func (p *Producer) getChannel() (*amqp.Channel, <-chan amqp.Confirmation, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ch != nil && !p.ch.IsClosed() {
		return p.ch, p.confirms, nil
	}

	ch, err := p.connManager.Channel()
	if err != nil {
		return nil, nil, err
	}

	// Включаем режим подтверждения доставки (Producer Confirms)
	if err := ch.Confirm(false); err != nil {
		_ = ch.Close()
		return nil, nil, fmt.Errorf("failed to put channel in confirm mode: %w", err)
	}

	confirms := ch.NotifyPublish(make(chan amqp.Confirmation, 1))
	p.ch = ch
	p.confirms = confirms

	return p.ch, p.confirms, nil
}

func (p *Producer) Publish(ctx context.Context, opts broker.ProduceOptions, payload any) error {
	body, err := broker.PreparePayload(&opts, payload)
	if err != nil {
		return fmt.Errorf("failed to marshal payload: %w", err)
	}
	return p.PublishRaw(ctx, opts, body)
}

func (p *Producer) PublishRaw(ctx context.Context, opts broker.ProduceOptions, body []byte) error {
	// Подтверждения приходят в один общий канал, поэтому публикацию и ожидание
	// подтверждения сериализуем — иначе можно прочитать Ack/Nack чужого сообщения.
	p.publishMu.Lock()
	defer p.publishMu.Unlock()

	ch, confirms, err := p.getChannel()
	if err != nil {
		return err
	}

	// Гарантируем существование Exchange (идемпотентная операция)
	if opts.Exchange != "" {
		if err := ch.ExchangeDeclare(opts.Exchange, "topic", true, false, false, false, nil); err != nil {
			return fmt.Errorf("exchange declare failed: %w", err)
		}
	}

	headers := amqp.Table{}
	for k, v := range opts.Headers {
		headers[k] = v
	}
	if opts.Delay > 0 {
		headers["x-delay"] = int64(opts.Delay.Milliseconds())
	}

	publishing := amqp.Publishing{
		MessageId:    opts.MessageID,
		ContentType:  opts.ContentType,
		DeliveryMode: amqp.Persistent, // Сохранять сообщение на диск
		Timestamp:    time.Now(),
		Headers:      headers,
		Body:         body,
	}

	err = ch.PublishWithContext(
		ctx,
		opts.Exchange,
		opts.RoutingKey,
		false, // mandatory
		false, // immediate
		publishing,
	)
	if err != nil {
		return fmt.Errorf("failed to publish message: %w", err)
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case confirmed, ok := <-confirms:
		if !ok {
			return fmt.Errorf("publish confirmation channel closed")
		}
		if !confirmed.Ack {
			return fmt.Errorf("broker NACKed the message (id=%s)", opts.MessageID)
		}
		return nil
	}
}

func (p *Producer) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.ch != nil && !p.ch.IsClosed() {
		return p.ch.Close()
	}
	return nil
}
