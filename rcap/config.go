package rcap

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcap"
	"github.com/lestrrat-go/strftime"
	"github.com/pelletier/go-toml/v2"
)

// Duration is a time.Duration that can be decoded from a TOML string such as
// "9h". go-toml v2 does not decode strings into time.Duration by itself.
type Duration time.Duration

// String returns the same format as time.Duration (e.g. "9h0m0s").
func (d Duration) String() string {
	return time.Duration(d).String()
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Set implements flag.Value (String is implemented above).
func (d *Duration) Set(s string) error {
	return d.UnmarshalText([]byte(s))
}

// Config struct is a root section of rcap-go configuration.
type Config struct {
	// Filename which has this configuration.
	Filename string

	// Rcap struct is a main section of rcap-go configuration.
	Rcap RcapConfig `toml:"rcap"`
}

// RcapConfig struct is a main section of rcap-go configuration.
// TODO: Add validator of Device and BpfRules.
type RcapConfig struct {
	// Params for libpcap.
	Device   string `toml:"device" validate:"required"`    // Device name.
	SnapLen  uint   `toml:"snaplen" validate:"gte=0"`      // Snap length.
	Promisc  bool   `toml:"promisc"`                       // Promiscuous mode.
	ToMs     uint   `toml:"toMs" validate:"gte=1,lte=500"` // Timeout when no packets are captured.
	BpfRules string `toml:"bpfRules"`                      // BPF rules.

	// Params for this program.
	FileFmt       string         `toml:"fileFmt" validate:"filepath"`               // Path to PCAP files.
	FileAppend    bool           `toml:"fileAppend"`                                // Append data if the file exists.
	OutputFormat  string         `toml:"outputFormat" validate:"oneof=pcap pcapng"` // Format of output files.
	Timezone      string         `toml:"timezone" validate:"timezone"`              // Timezone used for FileFmt.
	Location      *time.Location // Location data (i.e., Timezone)
	Interval      int64          `toml:"interval" validate:"gte=0"`       // Rotation interval (in second).
	Offset        int64          `toml:"offset" validate:"gte=0"`         // Deprecated: Rotation offset (in second).
	UTCOffset     Duration       `toml:"utcOffset"`                       // Rotation offset from UTC (in second).
	Sampling      float64        `toml:"sampling" validate:"gte=0,lte=1"` // Sampling rate.
	SamplingMode  bool           // Sampling mode.
	LogFile       string         `toml:"logFile" validate:"omitempty,filepath"` // Deprecated: Log file.
	UseSystemTime bool           `toml:"useSystemTime"`                         // Use system time or packet-captured time.
}

// DefaultConfig returns a Config filled with default values.
// go-toml v2 does not support the 'default' struct tag, so the values are set
// here and then overwritten by the values in the config file.
func DefaultConfig() *Config {
	return &Config{
		Rcap: RcapConfig{
			Device:     "any",
			SnapLen:    65535,
			Promisc:    true,
			ToMs:       100,
			FileFmt:    "dump/%Y%m%d/traffic-%Y%m%d%H%M00.pcap",
			FileAppend: true,
			Timezone:   "UTC",
			Interval:   60,
			Sampling:   1.0,

			OutputFormat: OutputFormatPcap,
		},
	}
}

func isValidDevice(name string) bool {
	devices, err := pcap.FindAllDevs()
	if err != nil {
		panic(err)
	}

	for _, device := range devices {
		if device.Name == name {
			return true
		}
	}

	return false
}

func isValidBpf(bpf string, device string, captureLength uint) bool {
	h, err := pcap.OpenLive(device, int32(captureLength), false, pcap.BlockForever)
	if err == nil {
		defer h.Close()
		return h.SetBPFFilter(bpf) == nil
	}

	// For test
	linkType := layers.LinkTypeEthernet
	log.Printf("The device linktype could not be detected. '%v' is used anyway.", linkType)
	_, err = pcap.CompileBPFFilter(linkType, int(captureLength), bpf)

	return err == nil
}

func CheckDeviceAndBpf(device string, bpf string, captureLength uint) error {
	if !isValidDevice(device) {
		return fmt.Errorf("invalid device: '%v'", device)
	}
	if !isValidBpf(bpf, device, captureLength) {
		return fmt.Errorf("invalid BPF: '%v'", bpf)
	}
	return nil
}

// CheckAndFormat method checks and formats the values in the configuration,
// and returns an error if the configuration is invalid.
func (c *Config) CheckAndFormat() error {
	validate := validator.New()

	if err := validate.Struct(c); err != nil {
		return err
	}
	// lestrrat-go/strftime returns an error for unsupported specifiers, so
	// reject them at startup instead of at the first file rotation.
	if _, err := strftime.New(c.Rcap.FileFmt); err != nil {
		return fmt.Errorf("invalid fileFmt: %w", err)
	}
	if err := CheckDeviceAndBpf(c.Rcap.Device, c.Rcap.BpfRules, c.Rcap.SnapLen); err != nil {
		return err
	}

	// no error is returned from LoadLocation because validator checks timezone value.
	c.Rcap.Location, _ = time.LoadLocation(c.Rcap.Timezone)
	c.Rcap.SamplingMode = (c.Rcap.Sampling < 1.0)

	return nil
}

// PrintToLog method prints config values to its log.
func (c *Config) PrintToLog() {
	r := &c.Rcap

	log.Printf("==== RCAP Config ====\n")
	log.Printf("- Filename: %v\n", c.Filename)
	log.Printf("- RCAP:\n")
	log.Printf("  - device:	%v\n", r.Device)
	log.Printf("  - snaplen:	%v\n", r.SnapLen)
	log.Printf("  - promisc:	%v\n", r.Promisc)
	log.Printf("  - toMs:	%v\n", r.ToMs)
	log.Printf("  - bpfRules:	%v\n", r.BpfRules)
	log.Printf("  - fileFmt:	%v\n", r.FileFmt)
	log.Printf("  - fileAppend:	%v\n", r.FileAppend)
	log.Printf("  - outputFormat:	%v\n", r.OutputFormat)
	log.Printf("  - timezone:	%v (location: %v)\n", r.Timezone, r.Location)
	log.Printf("  - interval:	%v\n", r.Interval)
	log.Printf("  - offset:	%v\n", r.Offset)
	log.Printf("  - utcOffset:	%v\n", r.UTCOffset)
	log.Printf("  - sampling:	%v (samplingMode: %v)\n", r.Sampling, r.SamplingMode)
	log.Printf("  - useSystemTime:	%v\n", r.UseSystemTime)
	log.Printf("=====================\n")
}

// LoadConfig loads a configuration from the given filename and returns an
// instance of Config struct.
func LoadConfig(filename string) (*Config, error) {
	// empty filename and file-not-found error are handled here.
	str, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}

	config := DefaultConfig()
	config.Filename = filename
	if err := toml.Unmarshal(str, config); err != nil {
		return nil, err
	}

	if err := config.CheckAndFormat(); err != nil {
		valErrs, ok := err.(validator.ValidationErrors)
		if ok {
			for _, valErr := range valErrs {
				log.Println(valErr.Error())
			}
		}
		return nil, fmt.Errorf("invalid config values: %w", err)
	}

	return config, nil
}
