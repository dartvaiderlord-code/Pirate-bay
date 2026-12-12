package ui

import (
	_ "embed"
	"encoding/base64"
	"strings"
)

//go:embed Manrope.ttf
var font []byte

//go:embed index.html
var page string

//go:embed style.css
var style string

//go:embed app.js
var script string

func HTML(token string) string {
	s := strings.Replace(page, `<link rel="stylesheet" href="style.css">`, "<style>"+style+"</style>", 1)
	s = strings.Replace(s, `<script src="app.js"></script>`, "<script>"+script+"</script>", 1)
	s = strings.Replace(s, "Manrope.ttf", "data:font/ttf;base64,"+base64.StdEncoding.EncodeToString(font), 1)
	return strings.ReplaceAll(s, "__SESSION__", token)
}
