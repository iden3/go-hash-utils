package sponge

import (
	"fmt"
	"math/big"

	"github.com/iden3/go-iden3-crypto/v2/bls12381"
	"github.com/iden3/go-iden3-crypto/v2/poseidon"
)

// Hasher selects the Poseidon instance, and with it the prime field the
// sponge absorbs into.
type Hasher int

const (
	// PoseidonBN254 is Poseidon over the BN254 scalar field. It is the zero
	// value, so the default behaviour is unchanged.
	PoseidonBN254 Hasher = iota
	// PoseidonBLS12381 is Poseidon over the BLS12-381 scalar field.
	PoseidonBLS12381
)

// spec describes one hasher. chunkSize must be small enough that every
// chunkSize-byte big-endian block is below that hasher's field modulus.
type spec struct {
	name      string
	hash      func([]*big.Int) (*big.Int, error)
	chunkSize int
	maxFrame  int
}

// specs is indexed by Hasher. A 31-byte block is below 2^248, which is under
// both the BN254 (~2^254) and BLS12-381 (~2^255) scalar field moduli, so it is
// safe for both. Both Poseidon implementations accept a state width of 2..17,
// that is at most 16 inputs per frame.
var specs = [...]spec{
	PoseidonBN254:    {name: "PoseidonBN254", hash: poseidon.Hash, chunkSize: 31, maxFrame: 16},
	PoseidonBLS12381: {name: "PoseidonBLS12381", hash: bls12381.Hash, chunkSize: 31, maxFrame: 16},
}

const (
	defaultFrameSize = 16
	minFrameSize     = 2
)

type options struct {
	frameSize int
	hasher    Hasher
}

type Option func(*options) error

// WithFrameSize sets the number of inputs hashed per frame. It must be at
// least 2 and at most the maximum of the selected hasher; the upper bound is
// checked once all options are resolved, so option order does not matter.
func WithFrameSize(frameSize int) Option {
	return func(o *options) error {
		if frameSize < minFrameSize {
			return fmt.Errorf("minimum frame size value is %d", minFrameSize)
		}
		o.frameSize = frameSize
		return nil
	}
}

// WithHasher selects the hash function and field. Default: PoseidonBN254.
func WithHasher(h Hasher) Option {
	return func(o *options) error {
		if h < 0 || int(h) >= len(specs) {
			return fmt.Errorf("unknown hasher %d", int(h))
		}
		o.hasher = h
		return nil
	}
}

// resolve applies opts and validates the result against the selected hasher.
func resolve(opts []Option) (options, spec, error) {
	o := options{frameSize: defaultFrameSize}
	for _, fn := range opts {
		if err := fn(&o); err != nil {
			return o, spec{}, err
		}
	}
	s := specs[o.hasher]
	if o.frameSize > s.maxFrame {
		return o, s, fmt.Errorf("maximum frame size value for %s is %d", s.name, s.maxFrame)
	}
	return o, s, nil
}

// HashBytes returns a Poseidon sponge hash of a msg byte slice split into
// blocks of 31 bytes. The Poseidon instance (and so the field) is selected
// with WithHasher: PoseidonBN254 (default) or PoseidonBLS12381.
func HashBytes(msg []byte, opts ...Option) (*big.Int, error) {
	o, s, err := resolve(opts)
	if err != nil {
		return nil, err
	}

	// not used inputs default to zero
	inputs := make([]*big.Int, o.frameSize)
	for j := 0; j < o.frameSize; j++ {
		inputs[j] = new(big.Int)
	}
	dirty := false
	var hash *big.Int

	k := 0
	for i := 0; i < len(msg)/s.chunkSize; i++ {
		dirty = true
		inputs[k].SetBytes(msg[s.chunkSize*i : s.chunkSize*(i+1)])
		if k == o.frameSize-1 {
			hash, err = s.hash(inputs)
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

	if len(msg)%s.chunkSize != 0 {
		// the last chunk of the message is less than 31 bytes
		// zero padding it, so that 0xdeadbeaf becomes
		// 0xdeadbeaf000000000000000000000000000000000000000000000000000000
		buf := make([]byte, s.chunkSize)
		copy(buf, msg[(len(msg)/s.chunkSize)*s.chunkSize:])
		inputs[k] = new(big.Int).SetBytes(buf)
		dirty = true
	}

	if dirty {
		// we haven't hashed something in the main sponge loop and need to do hash here
		hash, err = s.hash(inputs)
		if err != nil {
			return nil, err
		}
	}

	return hash, nil
}

// Hash returns a sponge hash of inputs with a configurable frame size. The
// Poseidon instance (and so the field) is selected with WithHasher:
// PoseidonBN254 (default) or PoseidonBLS12381.
func Hash(inputs []*big.Int, opts ...Option) (*big.Int, error) {
	o, s, err := resolve(opts)
	if err != nil {
		return nil, err
	}

	// not used frame default to zero
	frame := make([]*big.Int, o.frameSize)
	for j := 0; j < o.frameSize; j++ {
		frame[j] = new(big.Int)
	}
	dirty := false
	var hash *big.Int

	k := 0
	for i := 0; i < len(inputs); i++ {
		dirty = true
		frame[k] = inputs[i]
		if k == o.frameSize-1 {
			hash, err = s.hash(frame)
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
		hash, err = s.hash(frame)
		if err != nil {
			return nil, err
		}
	}

	return hash, nil
}
