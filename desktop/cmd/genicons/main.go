// Command genicons 生成方案 B「墨蓝徽章」高清启动图标。
//
// 母版坐标与描边颜色直接复用 assets 包（shieldOutline / checkMark / InkBlue /
// WarmWhite），不另画一套形状；PNG 由 assets.RenderBadgePNG 在目标尺寸下重绘，
// 因此 16..1024 每档都是原生分辨率，而不是放大位图。
//
// 用法（在 desktop 目录执行）：
//
//	go run ./cmd/genicons                      # 产出 ./icon.ico 与 ./icon.icns
//	go run ./cmd/genicons -ico path/a.ico -icns path/a.icns
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/govpn/ocserv-go-client/desktop/assets"
)

// icoSizes 是 Windows ICO 内嵌图片的尺寸档位（256 在 ICONDIRENTRY 中用 0 表示）。
var icoSizes = []int{16, 32, 48, 64, 128, 256}

// icnsEntries 是 macOS ICNS 的类型块与对应边长。
// ic10=1024、ic09=512、ic08=256、ic07=128、icp5=32、icp4=16。
var icnsEntries = []struct {
	typ  string
	size int
}{
	{"icp4", 16},
	{"icp5", 32},
	{"ic07", 128},
	{"ic08", 256},
	{"ic09", 512},
	{"ic10", 1024},
}

func main() {
	icoPath := flag.String("ico", "icon.ico", "输出 Windows ICO 路径")
	icnsPath := flag.String("icns", "icon.icns", "输出 macOS ICNS 路径")
	flag.Parse()

	if err := generate(*icoPath, *icnsPath); err != nil {
		log.Fatalf("生成图标失败: %v", err)
	}
	for _, path := range []string{*icoPath, *icnsPath} {
		info, err := os.Stat(path)
		if err != nil {
			log.Fatalf("检查产物失败 %s: %v", path, err)
		}
		fmt.Printf("已生成 %s（%d 字节）\n", path, info.Size())
	}
}

// generate 依次写出 ICO 与 ICNS 文件。
func generate(icoPath, icnsPath string) error {
	if err := os.WriteFile(icoPath, buildICO(), 0644); err != nil {
		return fmt.Errorf("写 ICO %s: %w", icoPath, err)
	}
	if err := os.WriteFile(icnsPath, buildICNS(), 0644); err != nil {
		return fmt.Errorf("写 ICNS %s: %w", icnsPath, err)
	}
	return nil
}

// buildICO 构造 ICO：6 字节 ICONDIR + 每档 16 字节 ICONDIRENTRY + PNG 数据。
// Vista+ 支持 ICO 内嵌 PNG，纯标准库即可生成，无需 cgo/ImageMagick。
func buildICO() []byte {
	type imageEntry struct {
		size int
		data []byte
	}
	entries := make([]imageEntry, 0, len(icoSizes))
	for _, size := range icoSizes {
		entries = append(entries, imageEntry{
			size: size,
			data: assets.RenderBadgePNG(size, assets.InkBlue, assets.WarmWhite),
		})
	}

	const entryLen = 16
	headerLen := 6 + entryLen*len(entries)
	total := headerLen
	for _, e := range entries {
		total += len(e.data)
	}
	buf := make([]byte, 0, total)

	// ICONDIR: Reserved=0, Type=1(icon), Count=N。
	buf = append(buf, 0, 0, 1, 0, byte(len(entries)), 0)
	offset := headerLen
	for _, e := range entries {
		dim := byte(e.size)
		if e.size == 256 {
			dim = 0
		}
		buf = append(buf, dim, dim, 0, 0) // Width, Height, ColorCount, Reserved
		buf = append(buf, 1, 0)           // Planes=1
		buf = append(buf, 32, 0)          // BitCount=32
		buf = appendU32LE(buf, uint32(len(e.data)))
		buf = appendU32LE(buf, uint32(offset))
		offset += len(e.data)
	}
	for _, e := range entries {
		buf = append(buf, e.data...)
	}
	return buf
}

// buildICNS 构造 ICNS：'icns' + 大端总长度 + 若干 (类型 4 字节 + 大端块长度 + PNG)。
// 块长度包含类型与长度字段自身（即 8 + PNG 字节数）。
func buildICNS() []byte {
	type chunk struct {
		typ  [4]byte
		data []byte
	}
	chunks := make([]chunk, 0, len(icnsEntries))
	for _, e := range icnsEntries {
		if len(e.typ) != 4 {
			panic("genicons: ICNS 类型必须是 4 字节: " + e.typ)
		}
		var typ [4]byte
		copy(typ[:], e.typ)
		chunks = append(chunks, chunk{
			typ:  typ,
			data: assets.RenderBadgePNG(e.size, assets.InkBlue, assets.WarmWhite),
		})
	}

	total := 8
	for _, c := range chunks {
		total += 8 + len(c.data)
	}
	buf := make([]byte, 0, total)
	buf = append(buf, 'i', 'c', 'n', 's')
	buf = appendU32BE(buf, uint32(total))
	for _, c := range chunks {
		buf = append(buf, c.typ[:]...)
		buf = appendU32BE(buf, uint32(8+len(c.data)))
		buf = append(buf, c.data...)
	}
	return buf
}

func appendU32LE(dst []byte, v uint32) []byte {
	var tmp [4]byte
	binary.LittleEndian.PutUint32(tmp[:], v)
	return append(dst, tmp[:]...)
}

func appendU32BE(dst []byte, v uint32) []byte {
	var tmp [4]byte
	binary.BigEndian.PutUint32(tmp[:], v)
	return append(dst, tmp[:]...)
}
