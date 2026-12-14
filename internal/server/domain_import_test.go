package server

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func TestParseDomainImportCSV(t *testing.T) {
	data := []byte("\ufeffHostname,Port,SNI\n Example.COM ,443,\nsecond.example.com,,tls.example.net\n")
	records, err := parseDomainImport("domains.CSV", data)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 2 {
		t.Fatalf("parsed %d records, want 2", len(records))
	}
	if records[0] != (domainImportRecord{Row: 2, Hostname: "Example.COM", Port: "443"}) {
		t.Fatalf("unexpected first CSV record: %#v", records[0])
	}
	if records[1] != (domainImportRecord{Row: 3, Hostname: "second.example.com", SNI: "tls.example.net"}) {
		t.Fatalf("unexpected second CSV record: %#v", records[1])
	}
}

func TestParseDomainImportXLSX(t *testing.T) {
	data := makeDomainImportXLSX(t)
	records, err := parseDomainImport("domains.xlsx", data)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 {
		t.Fatalf("parsed %d XLSX records, want 1", len(records))
	}
	want := domainImportRecord{Row: 2, Hostname: "xlsx.example.com", Port: "8443", SNI: "tls.example.net"}
	if records[0] != want {
		t.Fatalf("XLSX record=%#v, want %#v", records[0], want)
	}
}

func TestParseDomainImportRejectsUnsupportedAndInvalidFiles(t *testing.T) {
	for _, test := range []struct {
		name string
		data []byte
	}{
		{name: "unsupported", data: []byte("hostname\nexample.com")},
		{name: "invalid xlsx", data: []byte("not a zip file")},
		{name: "empty csv", data: []byte("hostname,port\n")},
	} {
		t.Run(test.name, func(t *testing.T) {
			filename := "domains.csv"
			if test.name != "empty csv" {
				filename = "domains.xlsx"
			}
			if _, err := parseDomainImport(filename, test.data); err == nil {
				t.Fatal("expected import parsing to fail")
			}
		})
	}
	if _, err := parseDomainImport("domains.csv", bytes.Repeat([]byte("x"), maxDomainImportFileSize+1)); err == nil {
		t.Fatal("expected oversized import file to be rejected")
	}
	if _, err := parseDomainImport("domains.xls", []byte("hostname\\nexample.com")); err == nil {
		t.Fatal("expected legacy XLS files to be rejected with a supported-format error")
	}
}

func TestParseDomainImportRejectsDuplicateHeadersAndTooManyRows(t *testing.T) {
	if _, err := parseDomainImportCSV([]byte("hostname,host\na.example.com,a.example.com\n")); err == nil {
		t.Fatal("expected duplicate hostname columns to be rejected")
	}
	var csv strings.Builder
	csv.WriteString("hostname\n")
	for index := 0; index <= maxDomainImportRows; index++ {
		fmt.Fprintf(&csv, "host-%d.example.com\n", index)
	}
	if _, err := parseDomainImportCSV([]byte(csv.String())); err == nil {
		t.Fatal("expected more than 100 rows to be rejected")
	}
}

func makeDomainImportXLSX(t *testing.T) []byte {
	t.Helper()
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	files := map[string]string{
		"xl/workbook.xml": `<?xml version="1.0" encoding="UTF-8"?><workbook xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Domains" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/sharedStrings.xml": `<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><si><t>hostname</t></si><si><t>port</t></si><si><t>sni</t></si><si><t>xlsx.example.com</t></si></sst>`,
		"xl/worksheets/sheet1.xml": `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" t="s"><v>1</v></c><c r="C1" t="s"><v>2</v></c></row><row r="2"><c r="A2" t="s"><v>3</v></c><c r="B2"><v>8443</v></c><c r="C2" t="inlineStr"><is><t>tls.example.net</t></is></c></row></sheetData></worksheet>`,
	}
	for name, value := range files {
		entry, err := writer.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = entry.Write([]byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}
