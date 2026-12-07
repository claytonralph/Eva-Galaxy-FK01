// SPDX-License-Identifier: Apache-2.0

// Package echoframe defines an application envelope for a future negotiated
// ECHO-R subchannel. It is not used by default application sessions.
package echoframe

import "fmt"

type Kind byte

const (
	Data       Kind = 0
	Receipt    Kind = 1
	MaxReceipt      = 8192
	MaxFrame        = 1 << 20 // existing transport message limit
)

// Encode reserves the first byte as the frame type, within the transport limit.
func Encode(kind Kind, payload []byte) ([]byte, error) {
	if err := validate(kind, len(payload)); err != nil {
		return nil, err
	}
	frame := make([]byte, 1+len(payload))
	frame[0] = byte(kind)
	copy(frame[1:], payload)
	return frame, nil
}

// Decode returns a view into a confirmed application message, not a verified
// receipt. Only call this for the negotiated ECHO-R application profile.
func Decode(frame []byte) (Kind, []byte, error) {
	if len(frame) == 0 {
		return 0, nil, fmt.Errorf("empty ECHO-R frame")
	}
	kind := Kind(frame[0])
	payload := frame[1:]
	if err := validate(kind, len(payload)); err != nil {
		return 0, nil, err
	}
	return kind, payload, nil
}

func validate(kind Kind, n int) error {
	if n >= MaxFrame {
		return fmt.Errorf("ECHO-R frame exceeds transport limit")
	}
	switch kind {
	case Data:
		return nil
	case Receipt:
		if n > 0 && n <= MaxReceipt {
			return nil
		}
		return fmt.Errorf("invalid receipt frame length")
	default:
		return fmt.Errorf("unknown ECHO-R frame kind")
	}
}
