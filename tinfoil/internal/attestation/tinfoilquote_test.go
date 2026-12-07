package attestation

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"testing"

	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

// fakeHost answers one request with a fixed reply.
type fakeHost struct {
	request bytes.Buffer
	reply   io.Reader
}

func (h *fakeHost) Write(p []byte) (int, error) { return h.request.Write(p) }
func (h *fakeHost) Read(p []byte) (int, error)  { return h.reply.Read(p) }

func hostReply(payload string) *fakeHost {
	return &fakeHost{reply: bytes.NewReader(append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...))}
}

// signedBody is the reply's quote for the body {9, 9, 9}.
const (
	signedBody       = `"quote":{"body":"CQkJ"},`
	quoteEntry       = `{"id":"from-host","role":"other","format":"` + collateral.TinfoilTDXQuoteV1Format + `","subjects":[],"data":{"signature_base64":"AQ==","endorsement":{"statement_base64":"Ag==","signature_base64":"Aw=="}}}`
	revocationsEntry = `{"format":"` + collateral.TinfoilTDXRevocationsV1Format + `","data":{"list_base64":"BA==","signature_base64":"BQ=="}}`
)

func TestRequestTinfoilQuoteKeepsOnlyTheExpectedEntries(t *testing.T) {
	report := bytes.Repeat([]byte{7}, 1024)
	host := hostReply(`{` + signedBody + `"collateral":[` + quoteEntry + `,` + revocationsEntry + `]}`)
	entries, err := requestTinfoilQuote(host, report, []byte{9, 9, 9})
	if err != nil {
		t.Fatal(err)
	}
	var sent tinfoilQuoteRequest
	frame := host.request.Bytes()
	if err := json.Unmarshal(frame[4:], &sent); err != nil || int(binary.BigEndian.Uint32(frame)) != len(frame)-4 || !bytes.Equal(sent.TDReport, report) {
		t.Fatalf("request frame does not carry the report: %v", err)
	}
	if len(entries) != 2 || entries[0].ID != tinfoilQuoteID || entries[1].ID != tinfoilRevocationsID {
		t.Fatalf("entries %+v", entries)
	}
	for _, entry := range entries {
		if entry.Role != collateral.RoleEndorsement || len(entry.Subjects) != 1 || entry.Subjects[0] != collateral.SubjectCPU {
			t.Fatalf("entry %q has the host's role or subjects: %+v", entry.ID, entry)
		}
	}
	set, err := collateral.Decode(entries)
	if err != nil || !bytes.Equal(set.CPU.TinfoilTDXQuote.Signature, []byte{1}) || !bytes.Equal(set.CPU.TinfoilTDXRevocations.List, []byte{4}) {
		t.Fatalf("entries do not decode to the host's data: %v", err)
	}
}

func TestRequestTinfoilQuoteRefusesOtherReplies(t *testing.T) {
	otherFormat := `{"format":"` + collateral.IntelPCSV1Format + `","data":{"responses":[]}}`
	unknownMember := `{"format":"` + collateral.TinfoilTDXRevocationsV1Format + `","data":{"list_base64":"BA==","signature_base64":"BQ==","extra":1}}`
	for name, reply := range map[string]*fakeHost{
		"entry of another format":    hostReply(`{` + signedBody + `"collateral":[` + quoteEntry + `,` + revocationsEntry + `,` + otherFormat + `]}`),
		"entry that does not decode": hostReply(`{` + signedBody + `"collateral":[` + quoteEntry + `,` + unknownMember + `]}`),
		"same format twice":          hostReply(`{` + signedBody + `"collateral":[` + quoteEntry + `,` + quoteEntry + `,` + revocationsEntry + `]}`),
		"no revocation list":         hostReply(`{` + signedBody + `"collateral":[` + quoteEntry + `]}`),
		"another body signed":        hostReply(`{"quote":{"body":"CQkK"},"collateral":[` + quoteEntry + `,` + revocationsEntry + `]}`),
		"no body named":              hostReply(`{"collateral":[` + quoteEntry + `,` + revocationsEntry + `]}`),
		"error":                      hostReply(`{"error":{"code":"not_enrolled","message":"no endorsement"}}`),
		"not JSON":                   hostReply(`quote`),
		"too large":                  {reply: bytes.NewReader(binary.BigEndian.AppendUint32(nil, tinfoilQuoteMaxReply+1))},
		"cut short":                  {reply: bytes.NewReader([]byte{0, 0, 0, 9, '{'})},
	} {
		t.Run(name, func(t *testing.T) {
			if entries, err := requestTinfoilQuote(reply, make([]byte, 1024), []byte{9, 9, 9}); err == nil {
				t.Fatalf("accepted %+v", entries)
			}
		})
	}
}
