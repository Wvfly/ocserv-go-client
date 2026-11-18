package auth

import (
	"net/http"
	"testing"
)

// TestExtractCookieValuesByteOrderCombinations 加固字节顺序契约：
// 无论打包行/独立行以何种顺序混合出现，拼接结果都必须严格等于原始出现顺序。
// 覆盖 Round 1 bug（打包行在后）之外的更多组合，防止修复只针对单一排列。
func TestExtractCookieValuesByteOrderCombinations(t *testing.T) {
	cases := []struct {
		name       string
		setCookies []string
		want       string
	}{
		{
			name: "独立行在前_打包行在后",
			setCookies: []string{
				"webvpn=P1; Path=/",
				"webvpn=P2; webvpn=P3; Path=/",
			},
			want: "P1P2P3",
		},
		{
			name: "多个打包行",
			setCookies: []string{
				"webvpn=P1; webvpn=P2; Path=/",
				"webvpn=P3; webvpn=P4; Path=/",
			},
			want: "P1P2P3P4",
		},
		{
			name: "交错_打包独立打包",
			setCookies: []string{
				"webvpn=P1; webvpn=P2; Path=/",
				"webvpn=P3; Path=/",
				"webvpn=P4; webvpn=P5; Path=/",
			},
			want: "P1P2P3P4P5",
		},
		{
			name: "引号内分号不误切_且保持顺序",
			setCookies: []string{
				"webvpn=\"P1;P2\"; Path=/",
				"webvpn=P3; Path=/",
			},
			want: "P1;P2P3",
		},
		{
			name: "打包行含属性夹在分块之间",
			setCookies: []string{
				"webvpn=P1; Path=/; webvpn=P2; Secure",
			},
			want: "P1P2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for _, sc := range tc.setCookies {
				h.Add("Set-Cookie", sc)
			}
			resp := &http.Response{StatusCode: http.StatusOK, Header: h}

			values := ExtractCookieValues(resp)
			if got := JoinCookieValues(values["webvpn"]); got != tc.want {
				t.Errorf("webvpn 拼接 = %q, 期望按字节顺序 %q", got, tc.want)
			}
			result := NewAuthResultFromResponse(resp)
			if result.SessionID != tc.want {
				t.Errorf("SessionID = %q, 期望 %q", result.SessionID, tc.want)
			}
		})
	}
}
