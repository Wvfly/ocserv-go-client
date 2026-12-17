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
