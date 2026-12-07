// SPDX-License-Identifier: Apache-2.0
package echoframe

import (
	"bytes"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	for _, kind := range []Kind{Data, Receipt} {
		payload := []byte{0, 1, 255, 42}
		frame, err := Encode(kind, payload)
		if err != nil {
			t.Fatal(err)
		}
		got, body, err := Decode(frame)
		if err != nil || got != kind || !bytes.Equal(body, payload) {
			t.Fatal("round trip failed")
		}
	}
}

func TestFrameBounds(t *testing.T) {
	for _, frame := range [][]byte{nil, {2}, {1}, append([]byte{1}, make([]byte, MaxReceipt+1)...)} {
		if _, _, err := Decode(frame); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	if _, err := Encode(Receipt, make([]byte, MaxReceipt+1)); err == nil {
		t.Fatal("oversized receipt accepted")
	}
	if _, err := Encode(Receipt, nil); err == nil {
		t.Fatal("empty receipt accepted")
	}
	if _, err := Encode(Kind(2), nil); err == nil {
		t.Fatal("unknown kind accepted")
	}
	if _, _, err := Decode([]byte{0}); err != nil {
		t.Fatal("empty data rejected")
	}
	if _, err := Encode(Data, make([]byte, MaxFrame)); err == nil {
		t.Fatal("oversized data accepted")
	}
	if _, err := Encode(Data, make([]byte, MaxFrame-1)); err != nil {
		t.Fatal("boundary data rejected")
	}
	if _, _, err := Decode(make([]byte, MaxFrame+1)); err == nil {
		t.Fatal("oversized frame accepted")
	}
	if _, err := Encode(Receipt, make([]byte, MaxReceipt)); err != nil {
		t.Fatal("boundary receipt rejected")
	}
}
