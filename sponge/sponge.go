package sponge

import (
	"errors"
	"math/big"

	"github.com/iden3/go-iden3-crypto/poseidon"
)

type options struct {
	frameSize int
}

const spongeChunkSize = 31
const defaultFrameSize = 16

type Option func(*options) error

func WithFrameSize(frameSize int) Option {
	return func(o *options) error {
		if frameSize < 2 {
			return errors.New("maximum frame size value is 2")
		}
		if frameSize > 16 {
			return errors.New("maximum frame size value is 16")
		}
		o.frameSize = frameSize
		return nil
	}
}

// HashBytes returns a Poseidon sponge hash of a msg byte slice split into
// blocks of 31 bytes. Potentially could be extended with other hash function
// instead of Poseidon in the future.
func HashBytes(msg []byte, opts ...Option) (*big.Int, error) {
	o := options{frameSize: defaultFrameSize}
	for _, fn := range opts {
		if err := fn(&o); err != nil {
			return nil, err
		}
	}

	// not used inputs default to zero
	inputs := make([]*big.Int, o.frameSize)
	for j := 0; j < o.frameSize; j++ {
		inputs[j] = new(big.Int)
	}
	dirty := false
	var hash *big.Int
	var err error

	k := 0
	for i := 0; i < len(msg)/spongeChunkSize; i++ {
		dirty = true
		inputs[k].SetBytes(msg[spongeChunkSize*i : spongeChunkSize*(i+1)])
		if k == o.frameSize-1 {
			hash, err = poseidon.Hash(inputs)
			dirty = false
			if err != nil {
				return nil, err
			}
			inputs = make([]*big.Int, o.frameSize)
			inputs[0] = hash
			for j := 1; j < o.frameSize; j++ {
				inputs[j] = new(big.Int)
			}
			k = 1
		} else {
			k++
		}
	}

	if len(msg)%spongeChunkSize != 0 {
		// the last chunk of the message is less than 31 bytes
		// zero padding it, so that 0xdeadbeaf becomes
		// 0xdeadbeaf000000000000000000000000000000000000000000000000000000
		var buf [spongeChunkSize]byte
		copy(buf[:], msg[(len(msg)/spongeChunkSize)*spongeChunkSize:])
		inputs[k] = new(big.Int).SetBytes(buf[:])
		dirty = true
	}

	if dirty {
		// we haven't hashed something in the main sponge loop and need to do hash here
		hash, err = poseidon.Hash(inputs)
		if err != nil {
			return nil, err
		}
	}

	return hash, nil
}

// Hash returns a sponge hash of inputs using Poseidon with configurable
// frame size. Potentially could be extended with other hash function
// instead of Poseidon in the future.
func Hash(inputs []*big.Int, opts ...Option) (*big.Int, error) {
	o := options{frameSize: defaultFrameSize}
	for _, fn := range opts {
		if err := fn(&o); err != nil {
			return nil, err
		}
	}

	// not used frame default to zero
	frame := make([]*big.Int, o.frameSize)
	for j := 0; j < o.frameSize; j++ {
		frame[j] = new(big.Int)
	}
	dirty := false
	var hash *big.Int
	var err error

	k := 0
	for i := 0; i < len(inputs); i++ {
		dirty = true
		frame[k] = inputs[i]
		if k == o.frameSize-1 {
			hash, err = poseidon.Hash(frame)
			dirty = false
			if err != nil {
				return nil, err
			}
			frame = make([]*big.Int, o.frameSize)
			frame[0] = hash
			for j := 1; j < o.frameSize; j++ {
				frame[j] = new(big.Int)
			}
			k = 1
		} else {
			k++
		}
	}

	if dirty {
		// we haven't hashed something in the main sponge loop and need to do hash here
		hash, err = poseidon.Hash(frame)
		if err != nil {
			return nil, err
		}
	}

	return hash, nil
}
