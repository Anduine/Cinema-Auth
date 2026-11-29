package rabbitmq

import (
	amqp "github.com/rabbitmq/amqp091-go"
)

type amqpMessage struct {
	delivery amqp.Delivery
}

func (m *amqpMessage) ID() string              { return m.delivery.MessageId }
func (m *amqpMessage) RoutingKey() string      { return m.delivery.RoutingKey }
func (m *amqpMessage) Body() []byte            { return m.delivery.Body }
func (m *amqpMessage) Headers() map[string]any { return m.delivery.Headers }
func (m *amqpMessage) Ack() error              { return m.delivery.Ack(false) }
func (m *amqpMessage) Nack(requeue bool) error { return m.delivery.Nack(false, requeue) }
