// Package assets 提供桌面壳内嵌图标。
//
// 本期不依赖外部 PNG 文件：用标准库 image/draw + 像素距离场在内存中绘制
// 1.5px 描边的盾牌图标，保证任何构建环境下（含未安装图标资源时）都能编译与运行。
//
// 盾牌/勾的归一化坐标 shieldOutline 与 checkMark 是唯一母版：常规托盘图标、
// Windows 状态色实心图标、高清启动图标（icon.ico / icon.icns）全部由这一组
// 坐标绘制，避免手画第二套形状导致视觉不一致。
//
// 用途：
//   - Icon：常规托盘/窗口图标，深墨蓝描边；
//   - DarkIcon：深色菜单栏场景，暖白描边；
//   - TemplateIcon：macOS 模板图标，纯黑描边（单色，系统按背景反色）；
//   - ConnectedIcon / DisconnectedIcon / ReconnectingIcon：Windows 托盘状态色图标；
//   - RenderBadgePNG：方案 B「墨蓝徽章」高清启动图标，供 cmd/genicons 生成 ico/icns。
package assets

// 重新生成高清启动图标（desktop/icon.ico 与 desktop/icon.icns）：
//
//	cd desktop && go generate ./assets
//
//go:generate go run ../cmd/genicons -ico ../icon.ico -icns ../icon.icns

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
	once sync.Once

	normalIcon          []byte
	darkIcon            []byte
	templateIcon        []byte
	menuBarIcon         []byte
	connectedIcon       []byte
	disconnectedIcon    []byte
	reconnectBrightIcon []byte
	reconnectDimIcon    []byte
)

// 暖白与深墨蓝，与登录页/状态页主题色一致；导出供图标生成器复用同一配色。
var (
	// InkBlue 是方案 B「墨蓝徽章」的圆角实心底色（#2E4A62）。
	InkBlue = color.RGBA{R: 0x2E, G: 0x4A, B: 0x62, A: 0xff}
	// WarmWhite 是盾牌/勾的描边色，也是实心状态图标的勾色（#F5F1E9）。
	WarmWhite = color.RGBA{R: 0xF5, G: 0xF1, B: 0xE9, A: 0xff}

	colorBlack = color.RGBA{R: 0x00, G: 0x00, B: 0x00, A: 0xff}

	// Windows 托盘状态色：未连接实心红、已连接实心绿、重连闪烁暗绿。
	colorDisconnected    = color.RGBA{R: 0xC0, G: 0x39, B: 0x2B, A: 0xff}
	colorConnected       = color.RGBA{R: 0x27, G: 0xAE, B: 0x60, A: 0xff}
	colorReconnectingDim = color.RGBA{R: 0x1E, G: 0x84, B: 0x49, A: 0xff}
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

// MenuBarIcon 返回 macOS 状态栏使用的彩色「墨蓝徽章」图标（PNG）。
// 与启动图标 icon.icns/icon.ico 共用 RenderBadge + InkBlue/WarmWhite 配色，
// 保证菜单栏与程序图标视觉一致。绝不能当 template 图标使用（会变单色）。
func MenuBarIcon() []byte {
	ensureIcons()
	return menuBarIcon
}

// ConnectedIcon 返回已连接状态的托盘图标（PNG，实心绿盾牌 + 暖白勾）。
func ConnectedIcon() []byte {
	ensureIcons()
	return connectedIcon
}

// DisconnectedIcon 返回未连接/失败/后端不可用状态的托盘图标（PNG，实心红盾牌 + 暖白勾）。
func DisconnectedIcon() []byte {
	ensureIcons()
	return disconnectedIcon
}

// ReconnectingIcon 返回重连/建链中间态的托盘图标。
// bright=true 为亮绿帧（#27AE60），false 为暗绿帧（#1E8449）；两帧交替即绿色闪烁。
func ReconnectingIcon(bright bool) []byte {
	ensureIcons()
	if bright {
		return reconnectBrightIcon
	}
	return reconnectDimIcon
}

func ensureIcons() {
	once.Do(func() {
		normalIcon = mustEncode(makeOutlineIcon(InkBlue))
		darkIcon = mustEncode(makeOutlineIcon(WarmWhite))
		templateIcon = mustEncode(makeOutlineIcon(colorBlack))
		menuBarIcon = RenderBadgePNG(iconSize, InkBlue, WarmWhite)
		connectedIcon = mustEncode(makeSolidIcon(colorConnected))
		disconnectedIcon = mustEncode(makeSolidIcon(colorDisconnected))
		reconnectBrightIcon = mustEncode(makeSolidIcon(colorConnected))
		reconnectDimIcon = mustEncode(makeSolidIcon(colorReconnectingDim))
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
			dist := minPolylineDistanceAt(px, py, shieldOutline, iconSize)
			if checkDist := minPolylineDistanceAt(px, py, checkMark, iconSize); checkDist < dist {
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

// makeSolidIcon 用 4x4 超采样判定盾牌内部并实心填充，再叠加暖白勾。
//
// 选择「实心盾牌 + 暖白勾」而不是「盾牌实心 + 镂空勾」：16px 托盘下镂空勾会
// 透出系统托盘背景（Windows 任务栏浅色/深色主题不定），勾容易消失；暖白勾在
// 红/绿底上始终保持高对比，两个状态都稳定可辨。
func makeSolidIcon(fill color.RGBA) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, iconSize, iconSize))
	const sub = 4
	const subArea = float64(sub * sub)

	for y := 0; y < iconSize; y++ {
		for x := 0; x < iconSize; x++ {
			covered := 0
			for sy := 0; sy < sub; sy++ {
				for sx := 0; sx < sub; sx++ {
					px := (float64(x) + (float64(sx)+0.5)/sub) / iconSize
					py := (float64(y) + (float64(sy)+0.5)/sub) / iconSize
					if pointInPolygon(px, py, shieldOutline) {
						covered++
					}
				}
			}
			if covered == 0 {
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: fill.R,
				G: fill.G,
				B: fill.B,
				A: uint8(float64(fill.A)*float64(covered)/subArea + 0.5),
			})
		}
	}

	// 勾使用比描边图标更粗的半宽（2px@32 → 16px 托盘约 2px 宽）。
	checkHalfWidth := 2.0 * float64(iconSize) / 32.0
	for y := 0; y < iconSize; y++ {
		for x := 0; x < iconSize; x++ {
			dist := minPolylineDistanceAt(float64(x)+0.5, float64(y)+0.5, checkMark, iconSize)
			coverage := checkHalfWidth + 0.5 - dist
			if coverage <= 0 {
				continue
			}
			blendOver(img, x, y, WarmWhite, clamp01(coverage))
		}
	}
	return img
}

// RenderBadge 绘制方案 B「墨蓝徽章」：圆角方形实心底 + 暖白盾牌描边 + 暖白勾。
//
// 与 makeOutlineIcon 共用 shieldOutline / checkMark / 距离场，仅增加圆角方底，
// 保证启动图标与托盘图标视觉同源。size 为输出边长（像素）。
func RenderBadge(size int, bg, stroke color.RGBA) *image.NRGBA {
	if size <= 0 {
		size = iconSize
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	half := float64(size) / 2.0
	radius := 0.22 * float64(size)
	strokeHalfWidth := 0.75 * float64(size) / 32.0
	if strokeHalfWidth < 0.6 {
		strokeHalfWidth = 0.6
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			px, py := float64(x)+0.5, float64(y)+0.5

			// 圆角矩形有符号距离场：负值在形状内部。
			qx := math.Abs(px-half) - (half - radius)
			qy := math.Abs(py-half) - (half - radius)
			sdf := math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) +
				math.Min(math.Max(qx, qy), 0) - radius
			bgCoverage := clamp01(0.5 - sdf)
			if bgCoverage <= 0 {
				continue
			}
			img.SetNRGBA(x, y, color.NRGBA{
				R: bg.R,
				G: bg.G,
				B: bg.B,
				A: uint8(float64(bg.A)*bgCoverage + 0.5),
			})

			dist := minPolylineDistanceAt(px, py, shieldOutline, size)
			if checkDist := minPolylineDistanceAt(px, py, checkMark, size); checkDist < dist {
				dist = checkDist
			}
			coverage := clamp01(strokeHalfWidth + 0.5 - dist)
			if coverage > 0 {
				blendOver(img, x, y, stroke, coverage)
			}
		}
	}
	return img
}

// RenderBadgePNG 是 RenderBadge 的 PNG 编码版本，供 ico/icns 生成器直接内嵌。
func RenderBadgePNG(size int, bg, stroke color.RGBA) []byte {
	return mustEncode(RenderBadge(size, bg, stroke))
}

// pointInPolygon 用射线法判断归一化点 (px,py) 是否在折线围成的多边形内。
func pointInPolygon(px, py float64, poly [][2]float64) bool {
	inside := false
	for i, j := 0, len(poly)-1; i < len(poly); j, i = i, i+1 {
		xi, yi := poly[i][0], poly[i][1]
		xj, yj := poly[j][0], poly[j][1]
		if (yi > py) != (yj > py) && px < (xj-xi)*(py-yi)/(yj-yi)+xi {
			inside = !inside
		}
	}
	return inside
}

// blendOver 把 src（alpha=srcAlpha）以 source-over 方式合成到 img 的 (x,y)，
// 全程使用非预乘 alpha，避免半透明像素色偏。
func blendOver(img *image.NRGBA, x, y int, src color.RGBA, srcAlpha float64) {
	sa := srcAlpha * float64(src.A) / 255.0
	if sa <= 0 {
		return
	}
	dst := img.NRGBAAt(x, y)
	da := float64(dst.A) / 255.0
	outA := sa + da*(1-sa)
	if outA <= 0 {
		return
	}
	img.SetNRGBA(x, y, color.NRGBA{
		R: uint8((float64(src.R)*sa+float64(dst.R)*da*(1-sa))/outA + 0.5),
		G: uint8((float64(src.G)*sa+float64(dst.G)*da*(1-sa))/outA + 0.5),
		B: uint8((float64(src.B)*sa+float64(dst.B)*da*(1-sa))/outA + 0.5),
		A: uint8(outA*255 + 0.5),
	})
}

func clamp01(v float64) float64 {
	if v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1
	}
	return v
}

// minPolylineDistance 是 64px 托盘图标的便捷封装。
func minPolylineDistance(px, py float64, points [][2]float64) float64 {
	return minPolylineDistanceAt(px, py, points, iconSize)
}

// minPolylineDistanceAt 返回点 (px,py) 到折线各段的最短距离（像素坐标，按 size 缩放）。
func minPolylineDistanceAt(px, py float64, points [][2]float64, size int) float64 {
	minDist := math.Inf(1)
	for i := 0; i+1 < len(points); i++ {
		ax, ay := points[i][0]*float64(size), points[i][1]*float64(size)
		bx, by := points[i+1][0]*float64(size), points[i+1][1]*float64(size)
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
