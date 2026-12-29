package rcap

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/pcap"
)

const (
	// SamplingDump holds the number of packets to dump sampling results.
	SamplingDump = 10000
)

type Runner struct {
	config             *Config
	reader             *Reader
	writer             *Writer
	doExit             atomic.Bool // set by the signal handling goroutine
	doReload           atomic.Bool // set by the signal handling goroutine
	numStatsPackets    uint64      // num{Stats,Captured,Sampled}Packets are used to dump sampling results
	numCapturedPackets uint64
	numSampledPackets  uint64
}

func NewRunner(c *Config) (*Runner, error) {
	r := &Runner{
		config:             c,
		numStatsPackets:    SamplingDump,
		numCapturedPackets: 0,
		numSampledPackets:  0,
	}

	return r, nil
}

func (r *Runner) Reload() error {
	if r.config.Filename == "" {
		err := errors.New("no config file is set")
		log.Printf("failed to reload config: %v", err)
		return err
	}

	newConfig, err := LoadConfig(r.config.Filename)
	if err != nil {
		log.Printf("failed to reload config: %v", err)
		log.Println("use the previous config instead.")
		return err
	}

	// TODO: re-init reader and writer only when configuration has changed.
	r.Close()

	log.Println("reload config and use the new config.")
	r.config = newConfig
	r.config.PrintToLog()

	return nil
}

func (r *Runner) setupReaderAndWriter() error {
	var err error

	if r.reader == nil {
		r.reader, err = NewReader(r.config)
		if err != nil {
			return err
		}
	}

	if r.writer == nil {
		// The current NewWriter returns no error.
		r.writer, _ = NewWriter(r.config, r.reader.LinkType())
	}

	return nil
}

func (r *Runner) getTimestamp(capinfo gopacket.CaptureInfo, pkterr error) int64 {
	if r.config.Rcap.UseSystemTime {
		return time.Now().Unix()
	}

	if pkterr != nil {
		return time.Now().Unix()
	}

	return capinfo.Timestamp.Unix()
}

func (r *Runner) printSamplingResult() {
	var ratio float32
	if r.numCapturedPackets == 0 {
		ratio = 0.0
	} else {
		ratio = float32(r.numSampledPackets) / float32(r.numCapturedPackets) * 100
	}

	log.Printf("sampling result: %v/%v (%.2f%%)\n", r.numSampledPackets, r.numCapturedPackets, ratio)
}

func (r *Runner) doSampling() bool {
	if !r.config.Rcap.SamplingMode {
		return true
	}

	sample := Random() < r.config.Rcap.Sampling

	r.numCapturedPackets++
	if sample {
		r.numSampledPackets++
	}

	if r.numCapturedPackets%r.numStatsPackets == 0 {
		r.printSamplingResult()
		r.numCapturedPackets = 0
		r.numSampledPackets = 0
	}

	return sample
}

func (r *Runner) Run() error {
	for !r.doExit.Load() {
		// Clear the flag before reloading not to lose SIGHUP received meanwhile.
		if r.doReload.Swap(false) {
			// Continue with the previous config even if reloading fails.
			// The error is already logged in Reload.
			_ = r.Reload()
		}

		if err := r.setupReaderAndWriter(); err != nil {
			return fmt.Errorf("failed to setup reader/writer: %w", err)
		}

		data, capinfo, pkterr := r.reader.ReadPacket()
		currentTime := r.getTimestamp(capinfo, pkterr)

		if err := r.writer.Update(currentTime); err != nil {
			return fmt.Errorf("failed to update writer: %w", err)
		}

		if pkterr != nil {
			switch pkterr {
			case pcap.NextErrorTimeoutExpired:
				// Go to next loop.
				// Do NOT log messages when it is timeouted.
				continue
			default:
				// Return error (unexpected error).
				return fmt.Errorf("failed to read packet: %w", pkterr)
			}
		}

		if !r.doSampling() {
			continue
		}

		if err := r.writer.WritePacket(capinfo, data); err != nil {
			return fmt.Errorf("failed to write packet: %w", err)
		}
	}

	return nil
}

func (r *Runner) Close() {
	if r.reader != nil {
		if err := r.reader.Close(); err != nil {
			log.Printf("failed to close reader: %v", err)
		}
		r.reader = nil
		log.Println("close reader.")
	}
	if r.writer != nil {
		if err := r.writer.Close(); err != nil {
			log.Printf("failed to close writer: %v", err)
		}
		r.writer = nil
		log.Println("close writer.")
	}
}

func Run(config *Config) error {
	// The current NewRunner returns no error.
	r, _ := NewRunner(config)

	// Trap signals.
	log.Println("trap signals (send SIGHUP to reload, SIGINT or SIGTERM to exit).")
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		for {
			s := <-sigc
			log.Println("SIGNAL:", s)

			switch s {
			case syscall.SIGHUP:
				r.doReload.Store(true)
			case syscall.SIGINT, syscall.SIGTERM:
				r.doExit.Store(true)
			}
		}
	}()

	defer r.Close()

	return r.Run()
}
