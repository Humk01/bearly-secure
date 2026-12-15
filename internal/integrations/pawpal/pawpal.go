package pawpal

import (
	"crypto/subtle"
	"fmt"
	"math"
)

type WebhookOutcome string

const (
	WebhookMalformed    WebhookOutcome = "malformed"
	WebhookApproved     WebhookOutcome = "approved"
	WebhookUnauthorized WebhookOutcome = "unauthorized"
)

type WebhookVerification struct {
	Outcome WebhookOutcome
	OrderID int64
}

func CreateCheckoutURL(orderID int64) string {
	return fmt.Sprintf("https://pawpal.example/checkout?orderId=%d", orderID)
}

func VerifyWebhook(providedKey, checkKey string, payload any) WebhookVerification {
	if same := subtle.ConstantTimeCompare([]byte(providedKey), []byte(checkKey)); same != 1 {
		return WebhookVerification{Outcome: WebhookUnauthorized}
	}
	payloadRecord, _ := payload.(map[string]any)
	orderID, orderOK := payloadRecord["orderId"].(float64)
	status, statusOK := payloadRecord["status"].(string)

	if !orderOK || !statusOK ||
		orderID < 0 ||
		orderID != math.Trunc(orderID) ||
		status != "approved" {
		return WebhookVerification{Outcome: WebhookMalformed}
	}
	return WebhookVerification{Outcome: WebhookApproved, OrderID: int64(orderID)}
}
