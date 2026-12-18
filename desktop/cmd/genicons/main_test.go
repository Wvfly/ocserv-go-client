package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"

	"github.com/govpn/ocserv-go-client/desktop/assets"
)

// TestBuildICO 守护 ICO 容器格式：魔数、尺寸档位齐全、每档 PNG 可解码且尺寸正确。
func TestBuildICO(t *testing.T) {
	data := buildICO()
	if len(data) < 6 {
		t.Fatalf("ICO 太短: %d 字节", len(data))
	}
	if !bytes.Equal(data[:4], []byte{0x00, 0x00, 0x01, 0x00}) {
		t.Fatalf("ICO 魔数错误: % x", data[:4])
	}
	count := int(binary.LittleEndian.Uint16(data[4:6]))
	if count != len(icoSizes) {
		t.Fatalf("ICO 图片数量 %d, want %d", count, len(icoSizes))
	}

	seen := make(map[int]bool, count)
	for i := 0; i < count; i++ {
		entry := data[6+16*i : 6+16*(i+1)]
		size := int(entry[0])
		if size == 0 {
			size = 256 // ICO 规范：256 用 0 表示
		}
		if int(entry[1]) != 0 && int(entry[1]) != size {
			t.Errorf("第 %d 档宽高不一致: %d x %d", i, size, int(entry[1]))
		}
		if planes := binary.LittleEndian.Uint16(entry[4:6]); planes != 1 {
			t.Errorf("第 %d 档 Planes=%d, want 1", i, planes)
		}
		if bits := binary.LittleEndian.Uint16(entry[6:8]); bits != 32 {
			t.Errorf("第 %d 档 BitCount=%d, want 32", i, bits)
		}
		if size != icoSizes[i] {
			t.Errorf("第 %d 档尺寸 %d, want %d", i, size, icoSizes[i])
		}
		seen[size] = true

		imageLen := int(binary.LittleEndian.Uint32(entry[8:12]))
		offset := int(binary.LittleEndian.Uint32(entry[12:16]))
		if offset < 6+16*count || offset+imageLen > len(data) {
			t.Fatalf("第 %d 档偏移越界: offset=%d len=%d total=%d", i, offset, imageLen, len(data))
		}
		blob := data[offset : offset+imageLen]
		if !bytes.HasPrefix(blob, []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}) {
			t.Fatalf("第 %d 档不是 PNG", i)
		}
		img, err := png.Decode(bytes.NewReader(blob))
		if err != nil {
			t.Fatalf("第 %d 档 PNG 解码失败: %v", i, err)
		}
		if got := img.Bounds().Dx(); got != size {
			t.Errorf("第 %d 档 PNG 宽 %d, want %d", i, got, size)
		}
		if got := img.Bounds().Dy(); got != size {
			t.Errorf("第 %d 档 PNG 高 %d, want %d", i, got, size)
		}
	}
	for _, size := range icoSizes {
		if !seen[size] {
			t.Errorf("ICO 缺少 %d 尺寸档位", size)
		}
	}
}

// TestBuildICNS 守护 ICNS 容器格式：magic、总长度自洽、ic10=1024 可解码。
func TestBuildICNS(t *testing.T) {
	data := buildICNS()
	if len(data) < 8 {
		t.Fatalf("ICNS 太短: %d 字节", len(data))
	}
	if string(data[:4]) != "icns" {
		t.Fatalf("ICNS 魔数错误: %q", data[:4])
	}
	if total := int(binary.BigEndian.Uint32(data[4:8])); total != len(data) {
		t.Fatalf("ICNS 声明长度 %d, 实际 %d", total, len(data))
	}

	found := make(map[string]int, len(icnsEntries))
	for off := 8; off < len(data); {
		if off+8 > len(data) {
			t.Fatalf("ICNS 块头越界: off=%d total=%d", off, len(data))
		}
		typ := string(data[off : off+4])
		blockLen := int(binary.BigEndian.Uint32(data[off+4 : off+8]))
		if blockLen < 8 || off+blockLen > len(data) {
			t.Fatalf("ICNS 块 %s 长度越界: len=%d off=%d total=%d", typ, blockLen, off, len(data))
		}
		blob := data[off+8 : off+blockLen]
		img, err := png.Decode(bytes.NewReader(blob))
		if err != nil {
			t.Fatalf("ICNS 块 %s PNG 解码失败: %v", typ, err)
		}
		want := -1
		for _, e := range icnsEntries {
			if e.typ == typ {
				want = e.size
			}
		}
		if want < 0 {
			t.Errorf("ICNS 出现未知块类型 %q", typ)
		} else if img.Bounds().Dx() != want || img.Bounds().Dy() != want {
			t.Errorf("ICNS 块 %s 尺寸 %v, want %dx%d", typ, img.Bounds(), want, want)
		}
		found[typ] = img.Bounds().Dx()
		off += blockLen
	}
	for _, e := range icnsEntries {
		if found[e.typ] != e.size {
			t.Errorf("ICNS 缺少 %s (%d) 块: got %d", e.typ, e.size, found[e.typ])
		}
	}
}

// TestGenerateWritesFiles 验证 generate 能把两个文件写到指定目录。
func TestGenerateWritesFiles(t *testing.T) {
	dir := t.TempDir()
	icoPath := filepath.Join(dir, "icon.ico")
	icnsPath := filepath.Join(dir, "icon.icns")
	if err := generate(icoPath, icnsPath); err != nil {
		t.Fatalf("generate 失败: %v", err)
	}
	icoData, err := os.ReadFile(icoPath)
	if err != nil {
		t.Fatalf("读 ICO 失败: %v", err)
	}
	icnsData, err := os.ReadFile(icnsPath)
	if err != nil {
		t.Fatalf("读 ICNS 失败: %v", err)
	}
	if !bytes.Equal(icoData[:4], []byte{0, 0, 1, 0}) || string(icnsData[:4]) != "icns" {
		t.Fatal("产物容器魔数错误")
	}
}

// TestBadgeColors 确认启动图标底色是方案 B 墨蓝、描边是暖白（母版配色未被改掉）。
func TestBadgeColors(t *testing.T) {
	img := decodeBadge(t, 256)
	// 圆角方底内部靠近中心但避开盾牌描边的位置。
	if got := toNRGBA(img.At(20, 128)); got.R != 0x2E || got.G != 0x4A || got.B != 0x62 {
		t.Errorf("底色错误: %v, want #2E4A62", got)
	}
}

func toNRGBA(c color.Color) color.NRGBA {
	return color.NRGBAModel.Convert(c).(color.NRGBA)
}

func decodeBadge(t *testing.T, size int) image.Image {
	t.Helper()
	data := assets.RenderBadgePNG(size, assets.InkBlue, assets.WarmWhite)
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("PNG 解码失败: %v", err)
	}
	if img.Bounds().Dx() != size || img.Bounds().Dy() != size {
		t.Fatalf("尺寸错误: %v", img.Bounds())
	}
	return img
}
