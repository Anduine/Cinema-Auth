package rabbitmq

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	amqp "github.com/rabbitmq/amqp091-go"
)

var ErrNotConnected = errors.New("rabbitmq: з’єднання не встановлено")

type ConnectionManager struct {
	url string

	mu          sync.RWMutex
	conn        *amqp.Connection
	isClosed    bool
	notifyReady []chan struct{} // Notification channels for subscribers when reconnecting
}

func NewConnectionManager(ctx context.Context, url string) *ConnectionManager {
	if url == "" {
		slog.Error("rabbitmq url is empty")
		os.Exit(1)
		return nil
	}

	cm := &ConnectionManager{
		url: url,
	}

	err := cm.connectWithRetry(ctx)
	if err != nil {
		slog.Error("Не вдалося підключитися до RabbitMQ", "url", url, "error", err)
		os.Exit(1)
		return nil
	}

	go cm.watchConnection(ctx)

	return cm
}

func (cm *ConnectionManager) connectWithRetry(ctx context.Context) error {
	backoff := 1 * time.Second
	maxBackoff := 30 * time.Second

	for {
		conn, err := amqp.Dial(cm.url)
		if err == nil {
			cm.mu.Lock()
			cm.conn = conn
			cm.mu.Unlock()
			slog.Info("Успішне підключення до RabbitMQ")
			cm.broadcastReady()
			return nil
		}

		slog.Warn("Невдале підключення до RabbitMQ, перепідключення...",
			"err", err.Error(),
			"next_retry_in", backoff,
		)

		select {
		case <-ctx.Done():
			return fmt.Errorf("Підключення до rabbitmq перервано контекстом: %w", ctx.Err())
		case <-time.After(backoff):
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (cm *ConnectionManager) watchConnection(ctx context.Context) {
	for {
		cm.mu.RLock()
		conn := cm.conn
		closed := cm.isClosed
		cm.mu.RUnlock()

		if closed || ctx.Err() != nil {
			return
		}

		if conn == nil {
			time.Sleep(time.Second)
			continue
		}

		closeErrChan := conn.NotifyClose(make(chan *amqp.Error, 1))

		select {
		case <-ctx.Done():
			return
		case err, ok := <-closeErrChan:
			cm.mu.RLock()
			manuallyClosed := cm.isClosed
			cm.mu.RUnlock()

			if manuallyClosed {
				return
			}

			if !ok || err != nil {
				slog.Error("З’єднання з RabbitMQ втрачено, ініціюється повторне підключення:", "err", err)
				_ = cm.connectWithRetry(ctx)
			}
		}
	}
}

func (cm *ConnectionManager) Channel() (*amqp.Channel, error) {
	cm.mu.RLock()
	defer cm.mu.RUnlock()

	if cm.conn == nil || cm.conn.IsClosed() {
		return nil, ErrNotConnected
	}
	return cm.conn.Channel()
}

func (cm *ConnectionManager) SubscribeReady() <-chan struct{} {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	ch := make(chan struct{}, 1)
	if cm.conn != nil && !cm.conn.IsClosed() {
		ch <- struct{}{}
	}
	cm.notifyReady = append(cm.notifyReady, ch)
	return ch
}

func (cm *ConnectionManager) broadcastReady() {
	cm.mu.RLock()
	defer cm.mu.RUnlock()

	for _, ch := range cm.notifyReady {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (cm *ConnectionManager) Close() error {
	cm.mu.Lock()
	defer cm.mu.Unlock()

	cm.isClosed = true
	if cm.conn != nil && !cm.conn.IsClosed() {
		return cm.conn.Close()
	}
	return nil
}
