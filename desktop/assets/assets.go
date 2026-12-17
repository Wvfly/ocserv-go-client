// Package assets 提供桌面壳内嵌图标。
//
// 本期不依赖外部 PNG 文件：用标准库 image/draw + 像素距离场在内存中绘制
// 1.5px 描边的盾牌图标，保证任何构建环境下（含未安装图标资源时）都能编译与运行。
//
// 三种用途：
//   - Icon：常规托盘/窗口图标，深墨蓝描边；
//   - DarkIcon：深色菜单栏场景，暖白描边；
//   - TemplateIcon：macOS 模板图标，纯黑描边（单色，系统按背景反色）。
package assets

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"sync"
)

// iconSize 提升到 64px，缩放至托盘尺寸时描边仍清晰。
const iconSize = 64

var (
	once         sync.Once
	normalIcon   []byte
	darkIcon     []byte
	templateIcon []byte
)

// 暖白与深墨蓝，与登录页/状态页主题色一致。
var (
	colorInkBlue   = color.RGBA{R: 0x2E, G: 0x4A, B: 0x62, A: 0xff}
	colorWarmWhite = color.RGBA{R: 0xF5, G: 0xF1, B: 0xE9, A: 0xff}
	colorBlack     = color.RGBA{R: 0x00, G: 0x00, B: 0x00, A: 0xff}
)

// shieldOutline 是盾牌外轮廓，坐标归一化到 [0,1]。
var shieldOutline = [][2]float64{
	{0.50, 0.09},
	{0.84, 0.23},
	{0.84, 0.50},
	{0.77, 0.65},
	{0.64, 0.79},
	{0.50, 0.91},
	{0.36, 0.79},
	{0.23, 0.65},
	{0.16, 0.50},
	{0.16, 0.23},
	{0.50, 0.09}, // 闭合左上斜边
}

// checkMark 是盾牌内的勾选轮廓，坐标归一化到 [0,1]。
var checkMark = [][2]float64{
	{0.35, 0.48},
	{0.45, 0.59},
	{0.66, 0.37},
}

// Icon 返回常规托盘/窗口图标（PNG，深墨蓝描边）。
func Icon() []byte {
	ensureIcons()
	return normalIcon
}

// DarkIcon 返回深色菜单栏场景使用的图标（PNG，暖白描边）。
func DarkIcon() []byte {
	ensureIcons()
	return darkIcon
}

// TemplateIcon 返回黑白模板图标（PNG）：仅黑色+透明，供 macOS SetTemplateIcon 使用。
func TemplateIcon() []byte {
	ensureIcons()
	return templateIcon
}

func ensureIcons() {
	once.Do(func() {
		normalIcon = mustEncode(makeOutlineIcon(colorInkBlue))
		darkIcon = mustEncode(makeOutlineIcon(colorWarmWhite))
		templateIcon = mustEncode(makeOutlineIcon(colorBlack))
	})
}

// makeOutlineIcon 用像素到线段的距离场绘制抗锯齿描边盾牌，背景保持透明。
//
// 描边基准宽度是 32px 下的 1.5px，随 iconSize 等比放大；半宽之外 0.5px
// 作为抗锯齿过渡带，避免小尺寸托盘图标出现锯齿。
func makeOutlineIcon(stroke color.RGBA) *image.NRGBA {
	// 用 NRGBA（非预乘 alpha）绘制：png 编码会直接写出原始 RGB，
	// 半透明描边不会出现彩色/暗色镶边。
	img := image.NewNRGBA(image.Rect(0, 0, iconSize, iconSize))
	halfWidth := 0.75 * float64(iconSize) / 32.0

	for y := 0; y < iconSize; y++ {
		for x := 0; x < iconSize; x++ {
			px := float64(x) + 0.5
			py := float64(y) + 0.5
			dist := minPolylineDistance(px, py, shieldOutline)
			if checkDist := minPolylineDistance(px, py, checkMark); checkDist < dist {
				dist = checkDist
			}

			coverage := halfWidth + 0.5 - dist
			if coverage <= 0 {
				continue
			}
			if coverage > 1 {
				coverage = 1
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: stroke.R,
				G: stroke.G,
				B: stroke.B,
				A: uint8(float64(stroke.A)*coverage + 0.5),
			})
		}
	}
	return img
}

// minPolylineDistance 返回点 (px,py) 到折线各段的最短距离（像素坐标）。
func minPolylineDistance(px, py float64, points [][2]float64) float64 {
	minDist := math.Inf(1)
	for i := 0; i+1 < len(points); i++ {
		ax, ay := points[i][0]*iconSize, points[i][1]*iconSize
		bx, by := points[i+1][0]*iconSize, points[i+1][1]*iconSize
		if d := distanceToSegment(px, py, ax, ay, bx, by); d < minDist {
			minDist = d
		}
	}
	return minDist
}

// distanceToSegment 返回点到线段 AB 的欧氏距离。
func distanceToSegment(px, py, ax, ay, bx, by float64) float64 {
	dx, dy := bx-ax, by-ay
	lengthSquared := dx*dx + dy*dy
	if lengthSquared == 0 {
		return math.Hypot(px-ax, py-ay)
	}
	t := ((px-ax)*dx + (py-ay)*dy) / lengthSquared
	if t < 0 {
		t = 0
	} else if t > 1 {
		t = 1
	}
	return math.Hypot(px-(ax+t*dx), py-(ay+t*dy))
}

func mustEncode(img image.Image) []byte {
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		// png.Encode 对内存 buffer 不会失败；保留 panic 以及早暴露实现错误。
		panic("assets: 生成内嵌 PNG 失败: " + err.Error())
	}
	return buf.Bytes()
}
