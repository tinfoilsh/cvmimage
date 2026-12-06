package attestation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"sync/atomic"
	"time"

	tdxclient "github.com/google/go-tdx-guest/client"
	tdxlinux "github.com/google/go-tdx-guest/client/linuxabi"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"golang.org/x/sys/unix"
)

const (
	// tinfoilQuotePort is the host's vsock port for Tinfoil quotes: second
	// signatures over the quote body of a TD on that host.
	tinfoilQuotePort     = 4051
	tinfoilQuoteTimeout  = 5 * time.Second
	tinfoilQuoteMaxReply = 64 * 1024

	tinfoilQuoteID       = "tinfoil-tdx-quote"
	tinfoilRevocationsID = "tinfoil-tdx-revocations"

	// A version 4 TDX quote holds its body after its header.
	tdxQuoteHeaderSize = 48
	tdxQuoteBodySize   = 584
)

type tinfoilQuoteRequest struct {
	TDReport []byte `json:"td_report"`
}

type tinfoilQuoteReply struct {
	Quote *struct {
		Body []byte `json:"body"`
	} `json:"quote"`
	Collateral []struct {
		Format string          `json:"format"`
		Data   json.RawMessage `json:"data"`
	} `json:"collateral"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

var tinfoilQuoteMissing atomic.Bool

// optionalTinfoilQuote returns the collateral that carries the host's Tinfoil
// quote of a TDX quote for reportData. A document without it is still served:
// a verifier that requires the second signature rejects it.
func optionalTinfoilQuote(reportData [64]byte, quote []byte) ([]collateral.Entry, error) {
	if platform, err := DevicePlatform(); err != nil || platform != PlatformTDX {
		return nil, nil
	}
	entries, err := tinfoilQuote(reportData, quote)
	if missing := err != nil; tinfoilQuoteMissing.Swap(missing) != missing {
		if missing {
			log.Printf("Attestation documents carry no Tinfoil quote: %v", err)
		} else {
			log.Printf("Attestation documents carry a Tinfoil quote")
		}
	}
	return entries, nil
}

func tinfoilQuote(reportData [64]byte, quote []byte) ([]collateral.Entry, error) {
	if len(quote) < tdxQuoteHeaderSize+tdxQuoteBodySize {
		return nil, fmt.Errorf("TDX quote of %d bytes holds no body", len(quote))
	}
	device, err := tdxclient.OpenDevice()
	if err != nil {
		return nil, err
	}
	defer device.Close()
	report := tdxlinux.TdxReportReq{ReportData: reportData}
	if result, err := device.Ioctl(tdxlinux.IocTdxGetReport, &report); err != nil || result != tdxlinux.TdxAttestSuccess {
		return nil, fmt.Errorf("getting TD report: result %d: %w", result, err)
	}

	host, err := dialTinfoilQuoteHost()
	if err != nil {
		return nil, fmt.Errorf("connecting to the host's quoting service: %w", err)
	}
	defer host.Close()
	return requestTinfoilQuote(host, report.TdReport[:], quote[tdxQuoteHeaderSize:tdxQuoteHeaderSize+tdxQuoteBodySize])
}

// dialTinfoilQuoteHost connects to the host's quoting service. The connection
// ends tinfoilQuoteTimeout later, however slowly the host answers.
func dialTinfoilQuoteHost() (*os.File, error) {
	deadline := time.Now().Add(tinfoilQuoteTimeout)
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	timeout := unix.NsecToTimeval(tinfoilQuoteTimeout.Nanoseconds())
	err = unix.SetsockoptTimeval(fd, unix.AF_VSOCK, unix.SO_VM_SOCKETS_CONNECT_TIMEOUT, &timeout)
	if err == nil {
		err = unix.Connect(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_HOST, Port: tinfoilQuotePort})
	}
	if err == nil {
		// Deadlines need a non-blocking descriptor.
		err = unix.SetNonblock(fd, true)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	host := os.NewFile(uintptr(fd), "vsock")
	if err := host.SetDeadline(deadline); err != nil {
		host.Close()
		return nil, err
	}
	return host, nil
}

// requestTinfoilQuote exchanges one length-prefixed request and reply with
// the host, for a TD report with the quote body that the document carries.
// The host is not trusted: only entries of the two expected formats that
// decode are kept, under this guest's own IDs.
func requestTinfoilQuote(host io.ReadWriter, tdReport, body []byte) ([]collateral.Entry, error) {
	request, err := json.Marshal(tinfoilQuoteRequest{TDReport: tdReport})
	if err != nil {
		return nil, err
	}
	if _, err := host.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(request))), request...)); err != nil {
		return nil, err
	}
	var size [4]byte
	if _, err := io.ReadFull(host, size[:]); err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint32(size[:]) > tinfoilQuoteMaxReply {
		return nil, fmt.Errorf("reply of %d bytes is too large", binary.BigEndian.Uint32(size[:]))
	}
	payload := make([]byte, binary.BigEndian.Uint32(size[:]))
	if _, err := io.ReadFull(host, payload); err != nil {
		return nil, err
	}
	var reply tinfoilQuoteReply
	if err := json.Unmarshal(payload, &reply); err != nil {
		return nil, fmt.Errorf("parsing reply: %w", err)
	}
	if reply.Error != nil {
		return nil, fmt.Errorf("host answered %.64q: %.256q", reply.Error.Code, reply.Error.Message)
	}
	// A register that changed between the two reports gives another body.
	if reply.Quote == nil || !bytes.Equal(reply.Quote.Body, body) {
		return nil, fmt.Errorf("host signed another quote body than the document's")
	}
	ids := map[string]string{
		collateral.TinfoilTDXQuoteV1Format:       tinfoilQuoteID,
		collateral.TinfoilTDXRevocationsV1Format: tinfoilRevocationsID,
	}
	entries := make([]collateral.Entry, 0, len(ids))
	for _, made := range reply.Collateral {
		id, ok := ids[made.Format]
		if !ok {
			return nil, fmt.Errorf("reply holds an entry of format %q", made.Format)
		}
		entries = append(entries, collateral.Entry{
			ID: id, Role: collateral.RoleEndorsement, Format: made.Format, Subjects: []string{collateral.SubjectCPU}, Data: []byte(made.Data),
		})
	}
	set, err := collateral.Decode(entries)
	if err != nil {
		return nil, err
	}
	if set.CPU.TinfoilTDXQuote == nil || set.CPU.TinfoilTDXRevocations == nil {
		return nil, fmt.Errorf("reply lacks the quote or the revocation list")
	}
	return entries, nil
}
