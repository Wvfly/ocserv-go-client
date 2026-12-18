package assets

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"testing"
)

func TestIconsAreValidPNG(t *testing.T) {
	cases := []struct {
		name   string
		data   []byte
		stroke color.NRGBA
	}{
		{"normal", Icon(), color.NRGBA{R: 0x2E, G: 0x4A, B: 0x62, A: 0xff}},
		{"dark", DarkIcon(), color.NRGBA{R: 0xF5, G: 0xF1, B: 0xE9, A: 0xff}},
		{"template", TemplateIcon(), color.NRGBA{R: 0, G: 0, B: 0, A: 0xff}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.data) == 0 {
				t.Fatal("图标数据为空")
			}
			img, err := png.Decode(bytes.NewReader(tc.data))
			if err != nil {
				t.Fatalf("PNG 解码失败: %v", err)
			}
			if got := img.Bounds(); got.Dx() != iconSize || got.Dy() != iconSize {
				t.Fatalf("尺寸 %v, want %dx%d", got, iconSize, iconSize)
			}

			// 盾牌描边必须抗锯齿：同时存在全透明、不透明与半透明像素。
			// 半透明像素的 RGB 必须保持描边原色，否则说明误用了预乘 alpha，
			// 在深色/浅色托盘背景上会出现彩色镶边。
			hasTransparent, hasOpaque, hasPartial := false, false, false
			for y := 0; y < iconSize; y++ {
				for x := 0; x < iconSize; x++ {
					c := color.NRGBAModel.Convert(img.At(x, y)).(color.NRGBA)
					switch {
					case c.A == 0:
						hasTransparent = true
					case c.A == 0xff:
						hasOpaque = true
					default:
						hasPartial = true
						if c.R != tc.stroke.R || c.G != tc.stroke.G || c.B != tc.stroke.B {
							t.Fatalf("半透明描边发生色偏: (%d,%d) = %v, want RGB %d/%d/%d",
								x, y, c, tc.stroke.R, tc.stroke.G, tc.stroke.B)
						}
					}
				}
			}
			if !hasTransparent || !hasOpaque || !hasPartial {
				t.Fatalf("描边抗锯齿异常: transparent=%v opaque=%v partial=%v",
					hasTransparent, hasOpaque, hasPartial)
			}

			// 盾牌必须闭合：顶边左右两半在中心 (0.5, 0.09) 附近都应有描边像素。
			if !hasStrokeNear(img, 0.42, 0.09) || !hasStrokeNear(img, 0.58, 0.09) {
				t.Fatal("盾牌顶边未闭合")
			}

			// 可选：设置 GOVPN_ASSET_DUMP=目录 时导出 PNG 供人工自查。
			if dir := os.Getenv("GOVPN_ASSET_DUMP"); dir != "" {
				path := filepath.Join(dir, "govpn-"+tc.name+".png")
				if err := os.WriteFile(path, tc.data, 0644); err != nil {
					t.Fatalf("导出 %s 失败: %v", path, err)
				}
			}
		})
	}
}

// hasStrokeNear 检查归一化坐标 (nx,ny) 的 2px 邻域内是否存在不透明描边像素。
func hasStrokeNear(img image.Image, nx, ny float64) bool {
	cx, cy := int(nx*float64(iconSize)), int(ny*float64(iconSize))
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			x, y := cx+dx, cy+dy
			if x < 0 || y < 0 || x >= iconSize || y >= iconSize {
				continue
			}
			_, _, _, a := img.At(x, y).RGBA()
			if a > 0x7fff {
				return true
			}
		}
	}
	return false
}

// TestStatusIconsAreValidPNG 守护三个托盘状态图标：合法 PNG、64x64、
// 盾牌内部为指定实心色、勾为暖白（16px 下暖白勾比镂空勾在深浅托盘底上都清晰）。
func TestStatusIconsAreValidPNG(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		fill color.NRGBA
	}{
		{"disconnected", DisconnectedIcon(), color.NRGBA{R: 0xC0, G: 0x39, B: 0x2B, A: 0xff}},
		{"connected", ConnectedIcon(), color.NRGBA{R: 0x27, G: 0xAE, B: 0x60, A: 0xff}},
		{"reconnect-bright", ReconnectingIcon(true), color.NRGBA{R: 0x27, G: 0xAE, B: 0x60, A: 0xff}},
		{"reconnect-dim", ReconnectingIcon(false), color.NRGBA{R: 0x1E, G: 0x84, B: 0x49, A: 0xff}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.data) == 0 {
				t.Fatal("图标数据为空")
			}
			img, err := png.Decode(bytes.NewReader(tc.data))
			if err != nil {
				t.Fatalf("PNG 解码失败: %v", err)
			}
			if got := img.Bounds(); got.Dx() != iconSize || got.Dy() != iconSize {
				t.Fatalf("尺寸 %v, want %dx%d", got, iconSize, iconSize)
			}
			// (0.5,0.75) 在盾牌内部且远离勾：取实心填充色。
			fill := color.NRGBAModel.Convert(img.At(32, 48)).(color.NRGBA)
			if fill.R != tc.fill.R || fill.G != tc.fill.G || fill.B != tc.fill.B || fill.A != 0xff {
				t.Errorf("盾牌填充色 = %v, want %v", fill, tc.fill)
			}
			// 中心落在勾上：暖白保证状态色图标在红/绿底上都有高对比。
			check := color.NRGBAModel.Convert(img.At(32, 32)).(color.NRGBA)
			if check.R != WarmWhite.R || check.G != WarmWhite.G || check.B != WarmWhite.B {
				t.Errorf("勾颜色 = %v, want %v", check, WarmWhite)
			}
		})
	}
}

// TestReconnectingFramesDiffer 证明闪烁的两帧确实是不同颜色，而不是同一张图。
func TestReconnectingFramesDiffer(t *testing.T) {
	if bytes.Equal(ReconnectingIcon(true), ReconnectingIcon(false)) {
		t.Fatal("亮绿与暗绿帧完全相同，闪烁不会生效")
	}
}

// TestMenuBarIconIsLauncherBadge 守护 macOS 状态栏图标与启动图标同源：
// MenuBarIcon 必须是合法 64x64 PNG，字节级等于 RenderBadgePNG(iconSize,
// InkBlue, WarmWhite)，且不是 TemplateIcon 那种纯黑单色模板图。
func TestMenuBarIconIsLauncherBadge(t *testing.T) {
	data := MenuBarIcon()
	if len(data) == 0 {
		t.Fatal("MenuBarIcon 数据为空")
	}
	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("PNG 解码失败: %v", err)
	}
	if got := img.Bounds(); got.Dx() != iconSize || got.Dy() != iconSize {
		t.Fatalf("尺寸 %v, want %dx%d", got, iconSize, iconSize)
	}

	// 与启动图标生成参数完全一致：同尺寸、同底色、同描边色。
	want := RenderBadgePNG(iconSize, InkBlue, WarmWhite)
	if !bytes.Equal(data, want) {
		t.Fatal("MenuBarIcon 与 RenderBadgePNG(iconSize, InkBlue, WarmWhite) 不一致，菜单栏将与启动图标不同源")
	}

	// 彩色徽章绝不是纯黑模板图，否则 SetIcon 会被系统当遮罩渲染成单色。
	if bytes.Equal(data, TemplateIcon()) {
		t.Fatal("MenuBarIcon 与 TemplateIcon 相同，会被系统当遮罩渲染成单色")
	}

	// (0.5,0.75) 在徽章内部、远离盾牌描边与勾，底色应为 InkBlue。
	bg := color.NRGBAModel.Convert(img.At(32, 48)).(color.NRGBA)
	if bg.R != InkBlue.R || bg.G != InkBlue.G || bg.B != InkBlue.B || bg.A != 0xff {
		t.Errorf("徽章底色 = %v, want %v", bg, InkBlue)
	}
}

func TestTemplateIconIsMonochrome(t *testing.T) {
	img, err := png.Decode(bytes.NewReader(TemplateIcon()))
	if err != nil {
		t.Fatalf("PNG 解码失败: %v", err)
	}
	bounds := img.Bounds()
	for y := bounds.Min.Y; y < bounds.Max.Y; y++ {
		for x := bounds.Min.X; x < bounds.Max.X; x++ {
			r, g, b, _ := img.At(x, y).RGBA()
			if r != 0 || g != 0 || b != 0 {
				t.Fatalf("模板图标必须纯黑: (%d,%d) = (%d,%d,%d)", x, y, r, g, b)
			}
		}
	}
}
