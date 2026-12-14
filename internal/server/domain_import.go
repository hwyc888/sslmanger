package server

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hwyc888/sslmanger/internal/domain"
	"github.com/hwyc888/sslmanger/internal/security"
)

const (
	maxDomainImportFileSize = 5 << 20
	maxDomainImportRows     = 100
	maxXLSXUncompressedSize = 20 << 20
)

type domainImportRecord struct {
	Row      int
	Hostname string
	Port     string
	SNI      string
}

type domainImportPreviewItem struct {
	Row       int    `json:"row"`
	Hostname  string `json:"hostname"`
	Port      int    `json:"port"`
	SNI       string `json:"sni"`
	Valid     bool   `json:"valid"`
	Duplicate bool   `json:"duplicate"`
	Error     string `json:"error,omitempty"`
}

type domainImportPreview struct {
	Items      []domainImportPreviewItem `json:"items"`
	ValidCount int                       `json:"validCount"`
	ErrorCount int                       `json:"errorCount"`
}

type xlsxWorkbook struct {
	Sheets []xlsxSheetRef `xml:"sheets>sheet"`
}

type xlsxSheetRef struct {
	RelID string `xml:"id,attr"`
}

type xlsxRelationships struct {
	Items []xlsxRelationship `xml:"Relationship"`
}

type xlsxRelationship struct {
	ID     string `xml:"Id,attr"`
	Target string `xml:"Target,attr"`
}

type xlsxSharedStrings struct {
	Items []xlsxSharedString `xml:"si"`
}

type xlsxSharedString struct {
	Plain string `xml:"t"`
	Runs  []struct {
		Text string `xml:"t"`
	} `xml:"r"`
}

type xlsxWorksheet struct {
	Rows []xlsxRow `xml:"sheetData>row"`
}

type xlsxRow struct {
	Number int        `xml:"r,attr"`
	Cells  []xlsxCell `xml:"c"`
}

type xlsxCell struct {
	Ref   string `xml:"r,attr"`
	Type  string `xml:"t,attr"`
	Value string `xml:"v"`
	Inline struct {
		Plain string `xml:"t"`
		Runs  []struct {
			Text string `xml:"t"`
		} `xml:"r"`
	} `xml:"is"`
}

func parseDomainImport(filename string, data []byte) ([]domainImportRecord, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("导入文件为空")
	}
	if len(data) > maxDomainImportFileSize {
		return nil, fmt.Errorf("导入文件不能超过 5 MiB")
	}

	switch strings.ToLower(filepath.Ext(filename)) {
	case ".csv":
		return parseDomainImportCSV(data)
	case ".xlsx":
		return parseDomainImportXLSX(data)
	default:
		return nil, fmt.Errorf("仅支持 CSV 或 XLSX 文件")
	}
}

func parseDomainImportCSV(data []byte) ([]domainImportRecord, error) {
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("CSV 格式错误: %w", err)
	}
	return domainImportRecordsFromRows(rows, nil)
}

func parseDomainImportXLSX(data []byte) ([]domainImportRecord, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("XLSX 文件不是有效的 ZIP 工作簿")
	}
	if len(reader.File) > 256 {
		return nil, fmt.Errorf("XLSX 文件包含过多内部文件")
	}

	files := make(map[string]*zip.File, len(reader.File))
	var totalSize uint64
	for _, file := range reader.File {
		totalSize += file.UncompressedSize64
		if totalSize > maxXLSXUncompressedSize {
			return nil, fmt.Errorf("XLSX 解压后的内容不能超过 20 MiB")
		}
		if _, exists := files[file.Name]; exists {
			return nil, fmt.Errorf("XLSX 文件包含重复的内部路径")
		}
		files[file.Name] = file
	}

	workbookData, err := readXLSXEntry(files, "xl/workbook.xml", 1<<20)
	if err != nil {
		return nil, fmt.Errorf("无法读取 XLSX 工作簿信息: %w", err)
	}
	var workbook xlsxWorkbook
	if err = xml.Unmarshal(workbookData, &workbook); err != nil || len(workbook.Sheets) == 0 || workbook.Sheets[0].RelID == "" {
		return nil, fmt.Errorf("XLSX 工作簿没有可读取的工作表")
	}

	relationsData, err := readXLSXEntry(files, "xl/_rels/workbook.xml.rels", 1<<20)
	if err != nil {
		return nil, fmt.Errorf("无法读取 XLSX 工作表关系: %w", err)
	}
	var relations xlsxRelationships
	if err = xml.Unmarshal(relationsData, &relations); err != nil {
		return nil, fmt.Errorf("XLSX 工作表关系格式错误")
	}
	target := ""
	for _, relation := range relations.Items {
		if relation.ID == workbook.Sheets[0].RelID {
			target = strings.TrimPrefix(relation.Target, "/")
			break
		}
	}
	if target == "" {
		return nil, fmt.Errorf("XLSX 第一张工作表不存在")
	}
	if !strings.HasPrefix(target, "xl/") {
		target = path.Join("xl", target)
	}
	target = path.Clean(target)
	if !strings.HasPrefix(target, "xl/worksheets/") {
		return nil, fmt.Errorf("XLSX 第一张工作表路径无效")
	}

	var sharedStrings []string
	if _, exists := files["xl/sharedStrings.xml"]; exists {
		sharedData, readErr := readXLSXEntry(files, "xl/sharedStrings.xml", 5<<20)
		if readErr != nil {
			return nil, fmt.Errorf("无法读取 XLSX 共享字符串: %w", readErr)
		}
		var shared xlsxSharedStrings
		if err = xml.Unmarshal(sharedData, &shared); err != nil {
			return nil, fmt.Errorf("XLSX 共享字符串格式错误")
		}
		sharedStrings = make([]string, 0, len(shared.Items))
		for _, item := range shared.Items {
			value := item.Plain
			for _, run := range item.Runs {
				value += run.Text
			}
			sharedStrings = append(sharedStrings, value)
		}
	}

	sheetData, err := readXLSXEntry(files, target, 10<<20)
	if err != nil {
		return nil, fmt.Errorf("无法读取 XLSX 第一张工作表: %w", err)
	}
	var sheet xlsxWorksheet
	if err = xml.Unmarshal(sheetData, &sheet); err != nil {
		return nil, fmt.Errorf("XLSX 工作表格式错误")
	}

	rows := make([][]string, 0, len(sheet.Rows))
	rowNumbers := make([]int, 0, len(sheet.Rows))
	for index, row := range sheet.Rows {
		values := make(map[int]string, len(row.Cells))
		maxColumn := -1
		for _, cell := range row.Cells {
			column, columnErr := xlsxColumnIndex(cell.Ref)
			if columnErr != nil {
				return nil, fmt.Errorf("XLSX 单元格引用无效: %s", cell.Ref)
			}
			value := cell.Value
			switch cell.Type {
			case "s":
				stringIndex, parseErr := strconv.Atoi(strings.TrimSpace(cell.Value))
				if parseErr != nil || stringIndex < 0 || stringIndex >= len(sharedStrings) {
					return nil, fmt.Errorf("XLSX 共享字符串索引无效")
				}
				value = sharedStrings[stringIndex]
			case "inlineStr":
				value = cell.Inline.Plain
				for _, run := range cell.Inline.Runs {
					value += run.Text
				}
			}
			values[column] = value
			if column > maxColumn {
				maxColumn = column
			}
		}
		if maxColumn < 0 {
			rows = append(rows, nil)
		} else {
			valuesRow := make([]string, maxColumn+1)
			for column, value := range values {
				valuesRow[column] = value
			}
			rows = append(rows, valuesRow)
		}
		rowNumber := row.Number
		if rowNumber == 0 {
			rowNumber = index + 1
		}
		rowNumbers = append(rowNumbers, rowNumber)
	}
	return domainImportRecordsFromRows(rows, rowNumbers)
}

func readXLSXEntry(files map[string]*zip.File, name string, limit int64) ([]byte, error) {
	file := files[name]
	if file == nil {
		return nil, fmt.Errorf("缺少 %s", name)
	}
	if file.UncompressedSize64 > uint64(limit) {
		return nil, fmt.Errorf("%s 超出大小限制", name)
	}
	stream, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer stream.Close()
	data, err := io.ReadAll(io.LimitReader(stream, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s 超出大小限制", name)
	}
	return data, nil
}

func xlsxColumnIndex(reference string) (int, error) {
	column := 0
	found := false
	for _, character := range strings.ToUpper(reference) {
		if character < 'A' || character > 'Z' {
			if found {
				break
			}
			return 0, fmt.Errorf("invalid cell reference")
		}
		found = true
		column = column*26 + int(character-'A'+1)
	}
	if !found {
		return 0, fmt.Errorf("invalid cell reference")
	}
	return column - 1, nil
}

func domainImportRecordsFromRows(rows [][]string, rowNumbers []int) ([]domainImportRecord, error) {
	if len(rows) == 0 {
		return nil, fmt.Errorf("导入文件缺少表头")
	}
	headers := make(map[string]int)
	hostnameColumn, portColumn, sniColumn := -1, -1, -1
	for index, raw := range rows[0] {
		header := strings.ToLower(strings.TrimSpace(raw))
		if index == 0 {
			header = strings.TrimPrefix(header, "\ufeff")
		}
		if header == "" {
			continue
		}
		if _, exists := headers[header]; exists {
			return nil, fmt.Errorf("表头重复: %s", header)
		}
		headers[header] = index
		switch header {
		case "hostname", "host", "domain":
			if hostnameColumn >= 0 {
				return nil, fmt.Errorf("只能有一个 hostname / host / domain 列")
			}
			hostnameColumn = index
		case "port":
			portColumn = index
		case "sni":
			sniColumn = index
		}
	}
	if hostnameColumn < 0 {
		return nil, fmt.Errorf("缺少必需的 hostname 列")
	}

	records := make([]domainImportRecord, 0, len(rows)-1)
	for index, row := range rows[1:] {
		blank := true
		for _, value := range row {
			if strings.TrimSpace(value) != "" {
				blank = false
				break
			}
		}
		if blank {
			continue
		}
		if len(records) >= maxDomainImportRows {
			return nil, fmt.Errorf("每次最多导入 %d 个域名", maxDomainImportRows)
		}
		rowNumber := index + 2
		if index+1 < len(rowNumbers) && rowNumbers[index+1] > 0 {
			rowNumber = rowNumbers[index+1]
		}
		records = append(records, domainImportRecord{
			Row: rowNumber, Hostname: importCell(row, hostnameColumn), Port: importCell(row, portColumn),
			SNI: importCell(row, sniColumn),
		})
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("没有可导入的域名数据")
	}
	return records, nil
}

func importCell(row []string, column int) string {
	if column < 0 || column >= len(row) {
		return ""
	}
	return strings.TrimSpace(row[column])
}

func (s *Server) readDomainImportUpload(w http.ResponseWriter, r *http.Request) (string, string, []byte, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, maxDomainImportFileSize+(1<<20))
	if err := r.ParseMultipartForm(1 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_import", "上传表单无效或文件超过大小限制")
		return "", "", nil, false
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	file, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_import", "请选择要导入的 CSV 或 XLSX 文件")
		return "", "", nil, false
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxDomainImportFileSize+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_import", "读取导入文件失败")
		return "", "", nil, false
	}
	if len(data) > maxDomainImportFileSize {
		writeError(w, http.StatusBadRequest, "invalid_import", "导入文件不能超过 5 MiB")
		return "", "", nil, false
	}
	return header.Filename, strings.TrimSpace(r.FormValue("groupId")), data, true
}

func (s *Server) previewDomainImport(records []domainImportRecord, groupID string) (domainImportPreview, error) {
	if groupID != "" {
		if _, err := s.store.GetDomainGroup(groupID); err != nil {
			return domainImportPreview{}, fmt.Errorf("目标域名分组不存在")
		}
	}
	domains, err := s.store.ListDomains()
	if err != nil {
		return domainImportPreview{}, err
	}
	existing := make(map[string]struct{}, len(domains))
	for _, item := range domains {
		existing[domainImportKey(item.Hostname, item.Port, item.SNI)] = struct{}{}
	}
	seen := make(map[string]int, len(records))
	preview := domainImportPreview{Items: make([]domainImportPreviewItem, 0, len(records))}
	for _, record := range records {
		item := domainImportPreviewItem{Row: record.Row, Hostname: record.Hostname}
		var rowErrors []string
		host, hostErr := domain.NormalizeHostname(record.Hostname)
		if hostErr != nil {
			rowErrors = append(rowErrors, "域名格式无效")
		} else {
			item.Hostname = host
		}
		port := 443
		if strings.TrimSpace(record.Port) != "" {
			parsedPort, parseErr := strconv.Atoi(strings.TrimSpace(record.Port))
			if parseErr != nil {
				port = 0
				rowErrors = append(rowErrors, "端口必须是 1 到 65535 之间的整数")
			} else {
				port = parsedPort
				if err := domain.ValidatePort(port); err != nil {
					rowErrors = append(rowErrors, "端口必须在 1 到 65535 之间")
				}
			}
		}
		item.Port = port
		sni := host
		if strings.TrimSpace(record.SNI) != "" {
			normalizedSNI, sniErr := domain.NormalizeHostname(record.SNI)
			if sniErr != nil {
				rowErrors = append(rowErrors, "TLS SNI 格式无效")
			} else {
				sni = normalizedSNI
			}
		}
		item.SNI = sni
		if len(rowErrors) == 0 {
			key := domainImportKey(host, port, sni)
			if _, exists := existing[key]; exists {
				item.Duplicate = true
				rowErrors = append(rowErrors, "域名、端口和 SNI 已存在")
			}
			if firstRow, duplicate := seen[key]; duplicate {
				item.Duplicate = true
				rowErrors = append(rowErrors, fmt.Sprintf("与文件第 %d 行重复", firstRow))
			} else {
				seen[key] = record.Row
			}
		}
		if len(rowErrors) == 0 {
			item.Valid = true
			preview.ValidCount++
		} else {
			item.Error = strings.Join(rowErrors, "；")
			preview.ErrorCount++
		}
		preview.Items = append(preview.Items, item)
	}
	return preview, nil
}

func domainImportKey(hostname string, port int, sni string) string {
	return fmt.Sprintf("%s|%d|%s", hostname, port, sni)
}

func (s *Server) handlePreviewDomainImport(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) {
		return
	}
	filename, groupID, data, ok := s.readDomainImportUpload(w, r)
	if !ok {
		return
	}
	if !s.validateDomainGroupID(w, groupID) {
		return
	}
	records, err := parseDomainImport(filename, data)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_import", err.Error())
		return
	}
	preview, err := s.previewDomainImport(records, groupID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (s *Server) handleCommitDomainImport(w http.ResponseWriter, r *http.Request) {
	if !s.requireGlobalResourceScope(w, r) {
		return
	}
	filename, groupID, data, ok := s.readDomainImportUpload(w, r)
	if !ok {
		return
	}
	if !s.validateDomainGroupID(w, groupID) {
		return
	}
	records, err := parseDomainImport(filename, data)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_import", err.Error())
		return
	}
	preview, err := s.previewDomainImport(records, groupID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}
	if preview.ErrorCount > 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error": map[string]string{"code": "import_validation_failed", "message": "导入文件包含无效或重复域名，请修正后重新预览"},
			"preview": preview,
		})
		return
	}

	domains := make([]domain.Domain, 0, len(preview.Items))
	for _, item := range preview.Items {
		id, idErr := security.NewID()
		if idErr != nil {
			writeError(w, http.StatusInternalServerError, "id_error", idErr.Error())
			return
		}
		domains = append(domains, domain.Domain{
			ID: id, Hostname: item.Hostname, Port: item.Port, SNI: item.SNI, GroupID: groupID,
			Status: "pending", CreatedAt: time.Now().UTC(),
		})
	}
	jobs, err := s.makeProbeJobs(domains)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "job_error", err.Error())
		return
	}
	if err = s.store.CreateDomainsAndJobs(domains, jobs); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			writeError(w, http.StatusConflict, "domain_exists", "域名数据在预览后发生变化，请重新预览")
			return
		}
		writeError(w, http.StatusInternalServerError, "storage_error", err.Error())
		return
	}

	actor := s.auditActor(r)
	s.startProbeJobs(domains, jobs, actor)
	jobIDs := make([]string, 0, len(jobs))
	for index, item := range domains {
		jobIDs = append(jobIDs, jobs[index].ID)
		s.recordAudit(r, "domain.import", item.ID, "accepted")
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"count": len(domains), "jobIds": jobIDs})
}
