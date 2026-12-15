package orders

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bootdotdev/learn-web-security/internal/storage"
)

type ShippingDetails struct {
	Name       string `json:"name"`
	Address    string `json:"address"`
	City       string `json:"city"`
	Region     string `json:"region"`
	PostalCode string `json:"postalCode"`
}

type serializedShippingDetails struct {
	Name       *string `json:"name"`
	Address    *string `json:"address"`
	City       *string `json:"city"`
	Region     *string `json:"region"`
	PostalCode *string `json:"postalCode"`
}

func EncryptShippingDetails(details ShippingDetails, keyRing *storage.Keyring) (string, error) {
	plaintext, err := json.Marshal(details)
	if err != nil {
		return "", fmt.Errorf("serialize shipping details: %w", err)
	}
	encryptedDetails, err := keyRing.Encrypt(plaintext)
	if err != nil {
		return "", fmt.Errorf("Encryption failed: %w", err)
	}
	return string(encryptedDetails), nil
}

func DecryptShippingDetails(serialized string, keyRing *storage.Keyring) (ShippingDetails, error) {
	var details serializedShippingDetails
	data, err := keyRing.Decrypt(serialized)
	if err != nil {
		return ShippingDetails{}, fmt.Errorf("Error Decrypting Data: %w", err)
	}
	if err := json.Unmarshal([]byte(data), &details); err != nil || details.Name == nil || details.Address == nil || details.City == nil || details.Region == nil || details.PostalCode == nil {
		return ShippingDetails{}, errors.New("invalid shipping details")
	}
	return ShippingDetails{
		Name:       *details.Name,
		Address:    *details.Address,
		City:       *details.City,
		Region:     *details.Region,
		PostalCode: *details.PostalCode,
	}, nil
}
