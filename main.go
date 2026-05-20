package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const version = "1.0.0"
const hashFilename = "extracted_hashes.txt"
const reportFilename = "extraction_report.txt"

// ---- Constants ----

const (
	nxMagic              = 0x4253584E // "BSXN"
	apsbMagic            = 0x42535041 // "BSPA"
	objectTypeMask       = 0x0000FFFF
	objectTypeNXSuper    = 0x00000001
	objectTypeFS         = 0x0000000D
	apfsKeybagObj        = 0x6B657973 // "keys"
	apfsVolKeybagObj     = 0x72656373 // "recs"
	apfsKeybagVer        = 2
	kbTagVolumeUnlockRec = 3
	kbTagVolumePWHint    = 4
)

var blobCookie = []byte{0x01, 0x16, 0x20, 0x17, 0x15, 0x05}

// Known recovery key UUIDs from hashcat's apfs2hashcat.py
// https://github.com/hashcat/hashcat/blob/master/tools/apfs2hashcat.py
var knownRecoveryUUIDs = []string{
	"64C0C6EB-0000-AA11-AA11-00306543ECAC",
	"D92A1CEC-18B6-D64E-BD8D-50F361C27507",
}

// ---- Types ----

type superblock struct {
	Checksum       uint64
	OID, XID       uint64
	OType          uint32
	Magic          uint32
	BlockSize      uint32
	UUID           []byte
	XPDescBlocks   uint32
	XPDescBase     int64
	XPDescIndex    uint32
	XPDescLen      uint32
	OmapOID        uint64
	FsOIDs         []uint64
	KeylockerStart int64
	KeylockerCount uint64
}

type keybagEntry struct {
	UUID    []byte
	Tag     uint16
	KeyLen  uint16
	KeyData []byte
}

type prange struct {
	StartAddr  int64
	BlockCount uint64
}

type kekBlob struct {
	UUID       []byte
	Unk82      []byte
	WrappedKEK []byte
	Iterations uint64
	Salt       []byte
}

type volumeInfo struct {
	UUID      []byte
	Name      string
	Encrypted bool
}

type extractResult struct {
	VolumeUUID string
	VolumeName string
	KEKUUID    string
	Hash       string
	Hint       string
	Iterations uint64
	IsRecovery bool
}

// ---- Crypto: AES-XTS ----

func decryptBlocksAESXTS(data []byte, blockNum, blockCount uint64, uuid []byte, blockSize uint64) []byte {
	c1, _ := aes.NewCipher(uuid[:16])
	c2, _ := aes.NewCipher(uuid[:16])
	result := make([]byte, len(data))
	uno := blockNum * (blockSize / 0x200)
	for off := uint64(0); off < blockSize*blockCount; off += 0x200 {
		decryptSectorXTS(c1, c2, result[off:off+0x200], data[off:off+0x200], uno)
		uno++
	}
	return result
}

func decryptSectorXTS(c1, c2 cipher.Block, dst, src []byte, unitNo uint64) {
	var tweakIn, tweak [16]byte
	binary.LittleEndian.PutUint64(tweakIn[:8], unitNo)
	c2.Encrypt(tweak[:], tweakIn[:])
	for i := 0; i < len(src); i += 16 {
		var blk, plain [16]byte
		xor16(blk[:], src[i:i+16], tweak[:])
		c1.Decrypt(plain[:], blk[:])
		xor16(dst[i:i+16], plain[:], tweak[:])
		multiplyTweak(&tweak)
	}
}

func xor16(dst, a, b []byte) {
	for i := 0; i < 16; i++ {
		dst[i] = a[i] ^ b[i]
	}
}

func multiplyTweak(t *[16]byte) {
	var cin, cout byte
	for k := 0; k < 16; k++ {
		cout = t[k] >> 7
		t[k] = (t[k] << 1) | cin
		cin = cout
	}
	if cout != 0 {
		t[0] ^= 0x87
	}
}

// ---- Crypto: Fletcher64 ----

func fletcher64(data []byte, init uint64) uint64 {
	s1, s2 := init&0xFFFFFFFF, init>>32
	for i := 0; i+3 < len(data); i += 4 {
		s1 = (s1 + uint64(binary.LittleEndian.Uint32(data[i:]))) % 0xFFFFFFFF
		s2 = (s2 + s1) % 0xFFFFFFFF
	}
	return (s2 << 32) | s1
}

func verifyBlock(block []byte) bool {
	if len(block) < 8 {
		return false
	}
	cs := binary.LittleEndian.Uint64(block[:8])
	if cs == 0 || cs == 0xFFFFFFFFFFFFFFFF {
		return false
	}
	r := fletcher64(block[8:], 0)
	r = fletcher64(block[:8], r)
	return r == 0
}

// ---- Crypto: Blob HMAC ----

func verifyBlobHMAC(storedHMAC, salt, inner []byte) bool {
	h := sha256.New()
	h.Write(blobCookie)
	h.Write(salt)
	key := h.Sum(nil)
	mac := hmac.New(sha256.New, key)
	mac.Write(inner)
	return hmac.Equal(mac.Sum(nil), storedHMAC)
}

// ---- TLV Parser ----

type tlvParser struct {
	data []byte
	pos  int
}

func (p *tlvParser) tagAndLen() (byte, int, error) {
	if p.pos >= len(p.data) {
		return 0, 0, fmt.Errorf("end of data")
	}
	tag := p.data[p.pos]
	p.pos++
	if p.pos >= len(p.data) {
		return 0, 0, fmt.Errorf("end of data")
	}
	b := p.data[p.pos]
	p.pos++
	var length int
	if b >= 0x80 {
		for i := 0; i < int(b&0x7F); i++ {
			if p.pos >= len(p.data) {
				return 0, 0, fmt.Errorf("end of data")
			}
			length = (length << 8) | int(p.data[p.pos])
			p.pos++
		}
	} else {
		length = int(b)
	}
	return tag, length, nil
}

func (p *tlvParser) uint64(expected byte) (uint64, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != expected {
		return 0, fmt.Errorf("expected tag 0x%02X", expected)
	}
	_, length, err := p.tagAndLen()
	if err != nil {
		return 0, err
	}
	var val uint64
	for i := 0; i < length; i++ {
		if p.pos >= len(p.data) {
			return 0, fmt.Errorf("end of data")
		}
		val = (val << 8) | uint64(p.data[p.pos])
		p.pos++
	}
	return val, nil
}

func (p *tlvParser) bytes(expected byte) ([]byte, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != expected {
		return nil, fmt.Errorf("expected tag 0x%02X", expected)
	}
	_, length, err := p.tagAndLen()
	if err != nil {
		return nil, err
	}
	if p.pos+length > len(p.data) {
		return nil, fmt.Errorf("data too short")
	}
	out := make([]byte, length)
	copy(out, p.data[p.pos:])
	p.pos += length
	return out, nil
}

func (p *tlvParser) remaining() []byte {
	r := p.data[p.pos:]
	p.pos = len(p.data)
	return r
}

// ---- APFS Parsing ----

func parseSuperblock(data []byte) (*superblock, error) {
	if len(data) < 1312 {
		return nil, fmt.Errorf("block too small: %d bytes", len(data))
	}
	sb := &superblock{}
	sb.Checksum = binary.LittleEndian.Uint64(data[0:])
	sb.OID = binary.LittleEndian.Uint64(data[8:])
	sb.XID = binary.LittleEndian.Uint64(data[16:])
	sb.OType = binary.LittleEndian.Uint32(data[24:])
	sb.Magic = binary.LittleEndian.Uint32(data[32:])
	if sb.Magic != nxMagic {
		return nil, fmt.Errorf("bad APFS magic: 0x%08X", sb.Magic)
	}
	sb.BlockSize = binary.LittleEndian.Uint32(data[36:])
	sb.UUID = make([]byte, 16)
	copy(sb.UUID, data[72:88])
	sb.XPDescBlocks = binary.LittleEndian.Uint32(data[104:])
	sb.XPDescBase = int64(binary.LittleEndian.Uint64(data[112:]))
	sb.XPDescIndex = binary.LittleEndian.Uint32(data[136:])
	sb.XPDescLen = binary.LittleEndian.Uint32(data[140:])
	sb.OmapOID = binary.LittleEndian.Uint64(data[160:])
	for i := 0; i < 100; i++ {
		oid := binary.LittleEndian.Uint64(data[184+i*8:])
		if oid != 0 {
			sb.FsOIDs = append(sb.FsOIDs, oid)
		}
	}
	sb.KeylockerStart = int64(binary.LittleEndian.Uint64(data[1296:]))
	sb.KeylockerCount = binary.LittleEndian.Uint64(data[1304:])
	return sb, nil
}

func parseKeybag(data []byte, expectedType uint32) ([]keybagEntry, error) {
	if len(data) < 48 {
		return nil, fmt.Errorf("keybag too small")
	}
	if binary.LittleEndian.Uint32(data[24:]) != expectedType {
		return nil, fmt.Errorf("keybag type mismatch: got 0x%08X, expected 0x%08X",
			binary.LittleEndian.Uint32(data[24:]), expectedType)
	}
	if binary.LittleEndian.Uint16(data[32:]) != apfsKeybagVer {
		return nil, fmt.Errorf("keybag version %d != %d", binary.LittleEndian.Uint16(data[32:]), apfsKeybagVer)
	}
	nkeys := int(binary.LittleEndian.Uint16(data[34:]))
	ptr := 48
	entries := make([]keybagEntry, 0, nkeys)
	for i := 0; i < nkeys; i++ {
		if ptr+24 > len(data) {
			break
		}
		e := keybagEntry{UUID: make([]byte, 16)}
		copy(e.UUID, data[ptr:])
		e.Tag = binary.LittleEndian.Uint16(data[ptr+16:])
		e.KeyLen = binary.LittleEndian.Uint16(data[ptr+18:])
		if ptr+24+int(e.KeyLen) > len(data) {
			break
		}
		e.KeyData = make([]byte, e.KeyLen)
		copy(e.KeyData, data[ptr+24:])
		entries = append(entries, e)
		ptr += (24 + int(e.KeyLen) + 0x0F) & ^0x0F
	}
	return entries, nil
}

func parsePrange(data []byte) prange {
	return prange{
		StartAddr:  int64(binary.LittleEndian.Uint64(data[0:])),
		BlockCount: binary.LittleEndian.Uint64(data[8:]),
	}
}

func decodeBlobHeader(data []byte) (hmacVal, salt, blob []byte, err error) {
	p := &tlvParser{data: data}
	inner, err := p.bytes(0x30)
	if err != nil {
		return nil, nil, nil, err
	}
	p = &tlvParser{data: inner}
	if _, err = p.uint64(0x80); err != nil {
		return nil, nil, nil, err
	}
	if hmacVal, err = p.bytes(0x81); err != nil {
		return nil, nil, nil, err
	}
	if salt, err = p.bytes(0x82); err != nil {
		return nil, nil, nil, err
	}
	blob = p.remaining()
	return
}

func verifyBlob(data []byte) ([]byte, bool) {
	hmacVal, salt, blob, err := decodeBlobHeader(data)
	if err != nil {
		return nil, false
	}
	if !verifyBlobHMAC(hmacVal, salt, blob) {
		return nil, false
	}
	return blob, true
}

func decodeKEKBlob(data []byte) (*kekBlob, error) {
	p := &tlvParser{data: data}
	hdr, err := p.bytes(0xA3)
	if err != nil {
		return nil, err
	}
	p = &tlvParser{data: hdr}
	kek := &kekBlob{}
	if _, err = p.uint64(0x80); err != nil {
		return nil, err
	}
	if kek.UUID, err = p.bytes(0x81); err != nil {
		return nil, err
	}
	if kek.Unk82, err = p.bytes(0x82); err != nil {
		return nil, err
	}
	if kek.WrappedKEK, err = p.bytes(0x83); err != nil {
		return nil, err
	}
	if kek.Iterations, err = p.uint64(0x84); err != nil {
		return nil, err
	}
	if kek.Salt, err = p.bytes(0x85); err != nil {
		return nil, err
	}
	return kek, nil
}

func formatHash(kek *kekBlob) string {
	unk82 := binary.LittleEndian.Uint32(kek.Unk82[:4])
	hashType, wrapLen := 2, 40
	if unk82 == 0x02 {
		hashType, wrapLen = 1, 24
	}
	wk := kek.WrappedKEK
	if len(wk) > wrapLen {
		wk = wk[:wrapLen]
	}
	return fmt.Sprintf("$fvde$%d$%d$%x$%d$%x", hashType, len(kek.Salt), kek.Salt, kek.Iterations, wk)
}

// ---- Volume Resolution ----

func resolveVolumes(f *os.File, sb *superblock) map[string]*volumeInfo {
	vols := make(map[string]*volumeInfo)
	bs := uint64(sb.BlockSize)
	if sb.OmapOID == 0 || len(sb.FsOIDs) == 0 {
		return vols
	}
	omapData, err := readBlocks(f, int64(sb.OmapOID), 1, bs)
	if err != nil || len(omapData) < 0x38 {
		return vols
	}
	treeOID := binary.LittleEndian.Uint64(omapData[0x30:])
	tree, err := readBlocks(f, int64(treeOID), 1, bs)
	if err != nil || len(tree) < 0x38 {
		return vols
	}

	// Parse omap B-tree to resolve fs OIDs -> physical addresses
	oidSet := make(map[uint64]bool)
	for _, oid := range sb.FsOIDs {
		oidSet[oid] = true
	}
	tsOff := int(binary.LittleEndian.Uint16(tree[0x28:]))
	tsLen := int(binary.LittleEndian.Uint16(tree[0x2A:]))
	keyAreaStart := tsOff + tsLen + 0x38
	valAreaEnd := int(bs) - 0x28
	nkeys := int(binary.LittleEndian.Uint32(tree[0x24:]))
	toc := tree[0x38:]

	for m := 0; m < nkeys; m++ {
		ds := m * 4
		if ds+4 > len(toc) {
			break
		}
		kOff := int(binary.LittleEndian.Uint16(toc[ds:]))
		vOff := int(binary.LittleEndian.Uint16(toc[ds+2:]))
		ks := kOff + keyAreaStart
		if ks+8 > len(tree) {
			break
		}
		keyOID := binary.LittleEndian.Uint64(tree[ks:])
		if !oidSet[keyOID] {
			continue
		}
		ve := valAreaEnd - vOff
		if ve < 0 || ve+0x10 > len(tree) {
			continue
		}
		paddr := binary.LittleEndian.Uint64(tree[ve+8:])

		blk, err := readBlocks(f, int64(paddr), 1, bs)
		if err != nil || len(blk) < 960 {
			continue
		}
		if (binary.LittleEndian.Uint32(blk[24:]) & objectTypeMask) != objectTypeFS {
			continue
		}
		if binary.LittleEndian.Uint32(blk[0x20:]) != apsbMagic {
			continue
		}
		uuid := make([]byte, 16)
		copy(uuid, blk[0xF0:0x100])
		nameBytes := blk[0x2C0:0x3C0]
		nameEnd := bytes.IndexByte(nameBytes, 0)
		name := string(nameBytes)
		if nameEnd >= 0 {
			name = string(nameBytes[:nameEnd])
		}
		encrypted := (binary.LittleEndian.Uint64(blk[0x108:]) & 0x01) == 0

		vols[uuidString(uuid)] = &volumeInfo{UUID: uuid, Name: name, Encrypted: encrypted}
	}
	return vols
}

// ---- Helpers ----

func uuidString(u []byte) string {
	if len(u) != 16 {
		return "<invalid>"
	}
	return fmt.Sprintf("%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
		u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15])
}

func isRecoveryKEK(uuid string) bool {
	for _, known := range knownRecoveryUUIDs {
		if strings.EqualFold(uuid, known) {
			return true
		}
	}
	return false
}

func readBlocks(f *os.File, blockNum int64, blockCount, blockSize uint64) ([]byte, error) {
	data := make([]byte, blockCount*blockSize)
	if _, err := f.Seek(blockNum*int64(blockSize), io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek to block %d: %w", blockNum, err)
	}
	if _, err := io.ReadFull(f, data); err != nil {
		return nil, fmt.Errorf("read at block %d: %w", blockNum, err)
	}
	return data, nil
}

// ---- Disk Discovery ----

type containerInfo struct {
	device, description string
}

func listAPFSContainers() []containerInfo {
	out, err := exec.Command("diskutil", "list").Output()
	if err != nil {
		return nil
	}
	var containers []containerInfo
	for _, line := range strings.Split(string(out), "\n") {
		t := strings.TrimSpace(line)
		if !strings.Contains(t, "Apple_APFS") {
			continue
		}
		for _, part := range strings.Fields(t) {
			if strings.HasPrefix(part, "disk") {
				containers = append(containers, containerInfo{"/dev/" + part, t})
				break
			}
		}
	}
	return containers
}

func discoverDevice() string {
	containers := listAPFSContainers()
	if len(containers) == 0 {
		fmt.Println("No APFS containers found via diskutil.")
		fmt.Println("Usage: apfsextract /dev/diskXsY")
		os.Exit(1)
	}
	if len(containers) == 1 {
		fmt.Printf("Found one APFS container: %s\n  %s\n", containers[0].device, containers[0].description)
		return containers[0].device
	}
	fmt.Println("APFS containers found:")
	for i, c := range containers {
		fmt.Printf("  [%d] %s - %s\n", i, c.device, c.description)
	}
	for {
		fmt.Printf("\nSelect container [0-%d]: ", len(containers)-1)
		var choice int
		if _, err := fmt.Scanf("%d", &choice); err == nil && choice >= 0 && choice < len(containers) {
			return containers[choice].device
		}
		fmt.Println("Invalid selection.")
	}
}

// ---- Extraction ----

func findLatestSuperblock(f *os.File, sb *superblock) *superblock {
	best := sb
	maxXID := sb.XID
	for paddr := sb.XPDescBase; paddr < sb.XPDescBase+int64(sb.XPDescBlocks); paddr++ {
		blk, err := readBlocks(f, paddr, 1, uint64(sb.BlockSize))
		if err != nil || !verifyBlock(blk) {
			continue
		}
		c, err := parseSuperblock(blk)
		if err != nil || (c.OType&objectTypeMask) != objectTypeNXSuper {
			continue
		}
		if c.XID > maxXID {
			maxXID = c.XID
			best = c
		}
	}
	return best
}

func extractHashes(devicePath string) ([]extractResult, error) {
	f, err := os.Open(devicePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fmt.Println("Reading container superblock...")
	blk0, err := readBlocks(f, 0, 1, 4096)
	if err != nil {
		return nil, fmt.Errorf("reading block 0: %w", err)
	}
	sb, err := parseSuperblock(blk0)
	if err != nil {
		return nil, err
	}
	bs := uint64(sb.BlockSize)
	fmt.Printf("  Block size: %d\n  Container UUID: %s\n", bs, uuidString(sb.UUID))

	if bs != 4096 {
		blk0, err = readBlocks(f, 0, 1, bs)
		if err != nil {
			return nil, err
		}
		sb, err = parseSuperblock(blk0)
		if err != nil {
			return nil, err
		}
	}

	fmt.Println("Scanning for latest superblock...")
	sb = findLatestSuperblock(f, sb)
	fmt.Printf("  Using transaction ID: %d\n", sb.XID)

	fmt.Println("Resolving volumes...")
	volumes := resolveVolumes(f, sb)
	if len(volumes) > 0 {
		fmt.Println("\nDiscovered volumes:")
		for uuid, vi := range volumes {
			enc := "encrypted"
			if !vi.Encrypted {
				enc = "unencrypted"
			}
			fmt.Printf("  %s  \"%s\"  (%s)\n", uuid, vi.Name, enc)
		}
	}

	if sb.KeylockerStart == 0 || sb.KeylockerCount == 0 {
		fmt.Println("\nNo encryption keybag found. Volume may not be encrypted.")
		return nil, nil
	}
	fmt.Printf("  Keylocker at block %d, %d block(s)\n", sb.KeylockerStart, sb.KeylockerCount)

	fmt.Println("Reading container keybag...")
	kbData, err := readBlocks(f, sb.KeylockerStart, sb.KeylockerCount, bs)
	if err != nil {
		return nil, fmt.Errorf("reading keybag: %w", err)
	}
	fmt.Println("Decrypting container keybag...")
	kbData = decryptBlocksAESXTS(kbData, uint64(sb.KeylockerStart), sb.KeylockerCount, sb.UUID, bs)
	if !verifyBlock(kbData[:bs]) {
		fmt.Println("WARNING: Container keybag checksum failed! Proceeding anyway.")
	}

	fmt.Println("Parsing container keybag...")
	cEntries, err := parseKeybag(kbData, apfsKeybagObj)
	if err != nil {
		return nil, err
	}
	fmt.Printf("  Found %d keybag entries\n", len(cEntries))

	var results []extractResult
	for _, entry := range cEntries {
		if entry.Tag != kbTagVolumeUnlockRec || entry.KeyLen != 16 {
			continue
		}
		volUUID := entry.UUID
		volUUIDStr := uuidString(volUUID)
		volName := ""
		if vi, ok := volumes[volUUIDStr]; ok {
			volName = vi.Name
			fmt.Printf("\nProcessing volume: %s \"%s\"\n", volUUIDStr, volName)
		} else {
			fmt.Printf("\nProcessing volume: %s\n", volUUIDStr)
		}

		pr := parsePrange(entry.KeyData)
		fmt.Printf("  Volume keybag at block %d, %d block(s)\n", pr.StartAddr, pr.BlockCount)

		vkb, err := readBlocks(f, pr.StartAddr, pr.BlockCount, bs)
		if err != nil {
			fmt.Printf("  Error reading volume keybag: %v\n", err)
			continue
		}
		vkb = decryptBlocksAESXTS(vkb, uint64(pr.StartAddr), pr.BlockCount, volUUID, bs)
		if !verifyBlock(vkb[:bs]) {
			fmt.Println("  WARNING: Volume keybag checksum failed!")
		}

		vEntries, err := parseKeybag(vkb, apfsVolKeybagObj)
		if err != nil {
			fmt.Printf("  Error parsing volume keybag: %v\n", err)
			continue
		}

		var hint string
		for _, ve := range vEntries {
			if ve.Tag == kbTagVolumePWHint {
				hint = strings.TrimRight(string(ve.KeyData), "\x00")
				fmt.Printf("  Password hint: %s\n", hint)
			}
		}

		for _, ve := range vEntries {
			if ve.Tag != kbTagVolumeUnlockRec {
				continue
			}
			inner, ok := verifyBlob(ve.KeyData)
			if !ok {
				fmt.Println("  WARNING: Blob HMAC verification failed, skipping")
				continue
			}
			kek, err := decodeKEKBlob(inner)
			if err != nil {
				fmt.Printf("  WARNING: Failed to parse KEK blob: %v\n", err)
				continue
			}
			hashStr := formatHash(kek)
			kekUUID := uuidString(kek.UUID)
			recovery := isRecoveryKEK(kekUUID)

			fmt.Printf("  KEK UUID: %s\n", kekUUID)
			if recovery {
				fmt.Println("  *** WARNING: RECOVERY KEY - cracking this will NOT yield the user password ***")
			}
			fmt.Printf("  Iterations: %d\n", kek.Iterations)
			fmt.Printf("  Hash: %s\n", hashStr)

			results = append(results, extractResult{
				VolumeUUID: volUUIDStr, VolumeName: volName, KEKUUID: kekUUID,
				Hash: hashStr, Hint: hint, Iterations: kek.Iterations, IsRecovery: recovery,
			})
		}
	}
	return results, nil
}

// ---- Output ----

func findOutputDir() string {
	if len(os.Args) > 2 {
		p := os.Args[2]
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			return p
		}
		if d := filepath.Dir(p); d != "" {
			return d
		}
	}
	if entries, err := os.ReadDir("/Volumes"); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			vp := filepath.Join("/Volumes", e.Name())
			tf, err := os.Create(filepath.Join(vp, ".apfsextract_test"))
			if err != nil {
				continue
			}
			tf.Close()
			os.Remove(filepath.Join(vp, ".apfsextract_test"))
			return vp
		}
	}
	return "."
}

func writeResults(results []extractResult, outputDir string) {
	hp := filepath.Join(outputDir, hashFilename)
	rp := filepath.Join(outputDir, reportFilename)

	hf, err := os.Create(hp)
	if err != nil {
		fmt.Printf("\nWARNING: Could not write %s: %v\nCopy the hash(es) above manually.\n", hp, err)
		return
	}
	for _, r := range results {
		fmt.Fprintln(hf, r.Hash)
	}
	hf.Close()
	fmt.Printf("\nHash file written to: %s\n", hp)

	rf, err := os.Create(rp)
	if err != nil {
		fmt.Printf("WARNING: Could not write %s: %v\n", rp, err)
		return
	}
	fmt.Fprintf(rf, "APFSExtract v%s - Extraction Report\nDate: %s\n%s\n\n",
		version, time.Now().Format(time.RFC3339), strings.Repeat("=", 60))
	for i, r := range results {
		fmt.Fprintf(rf, "Entry %d:\n  Volume UUID : %s\n", i+1, r.VolumeUUID)
		if r.VolumeName != "" {
			fmt.Fprintf(rf, "  Volume Name : %s\n", r.VolumeName)
		}
		fmt.Fprintf(rf, "  KEK UUID    : %s\n", r.KEKUUID)
		if r.IsRecovery {
			fmt.Fprintf(rf, "                *** RECOVERY KEY - will NOT yield user password ***\n")
		}
		fmt.Fprintf(rf, "  Iterations  : %d\n", r.Iterations)
		if r.Hint != "" {
			fmt.Fprintf(rf, "  PW Hint     : %s\n", r.Hint)
		}
		fmt.Fprintf(rf, "  Hash        : %s\n\n", r.Hash)
	}
	fmt.Fprintf(rf, "%s\nHashcat usage:\n  hashcat -m 16700 %s <wordlist>  (AES-128 / $fvde$1)\n  hashcat -m 18300 %s <wordlist>  (AES-256 / $fvde$2)\n",
		strings.Repeat("=", 60), hashFilename, hashFilename)
	rf.Close()
	fmt.Printf("Report written to: %s\n", rp)

	fmt.Printf("\nTo crack, transfer '%s' to your cracking machine and run:\n", hashFilename)
	fmt.Println("  hashcat -m 16700 extracted_hashes.txt <wordlist>  (for $fvde$1)")
	fmt.Println("  hashcat -m 18300 extracted_hashes.txt <wordlist>  (for $fvde$2)")
}

// ---- Main ----

func main() {
	fmt.Println("")
	fmt.Println("  APFSExtract v" + version)
	fmt.Println("  APFS FileVault Hash Extractor")
	fmt.Println("  Extracts $fvde$ hashes for hashcat (modes 16700 / 18300)")
	fmt.Println("")

	var devicePath string
	if len(os.Args) > 1 {
		devicePath = os.Args[1]
	} else {
		devicePath = discoverDevice()
	}
	fmt.Printf("\nTarget device: %s\n", devicePath)

	results, err := extractHashes(devicePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nError: %v\n", err)
		if os.IsPermission(err) {
			fmt.Fprintln(os.Stderr, "This tool must be run as root (sudo) or from Recovery mode.")
		}
		os.Exit(1)
	}
	if len(results) == 0 {
		fmt.Println("\nNo hashes extracted. Volume may not be FileVault encrypted.")
		os.Exit(1)
	}

	fmt.Printf("\n%s\nEXTRACTION COMPLETE\n%s\n", strings.Repeat("=", 70), strings.Repeat("=", 70))
	for _, r := range results {
		fmt.Printf("\nVolume UUID : %s\n", r.VolumeUUID)
		if r.VolumeName != "" {
			fmt.Printf("Volume Name : %s\n", r.VolumeName)
		}
		fmt.Printf("KEK UUID    : %s\n", r.KEKUUID)
		if r.IsRecovery {
			fmt.Println("              *** RECOVERY KEY - cracking this will NOT yield the user password ***")
		}
		fmt.Printf("Iterations  : %d\n", r.Iterations)
		if r.Hint != "" {
			fmt.Printf("PW Hint     : %s\n", r.Hint)
		}
		fmt.Printf("Hash        : %s\n", r.Hash)
	}

	writeResults(results, findOutputDir())
}
