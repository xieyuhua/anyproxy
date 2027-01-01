package ntunnel

import (
	"database/sql"
	"fmt"
	"html"
	"runtime"
	"strings"

	_ "modernc.org/sqlite"
)

// testPage 是隧道端点为 GET 请求或缺少必需参数的 POST 返回的 HTML 页面，
// 仿照 Navicat 自带的隧道脚本：包含一张环境自检表，以及在浏览器端发起
// actn=C 连接测试并解析二进制头/错误 block 的脚本。
// testPage is the HTML page served by a tunnel endpoint for GET requests or
// POSTs missing required parameters, mirroring Navicat's own tunnel scripts:
// an environment self-check table plus a browser-side connection test that
// POSTs actn=C and decodes the binary header/error block.
type testPage struct {
	backend   Backend
	version   uint16
	title     string
	heading   string
	subtitle  string
	copyright string
	rows      []testPageRow
}

// testPageRow 是自检表中的一行：描述、是否通过以及显示文本。
type testPageRow struct {
	desc string
	succ bool
	text string
}

// buildTestPage 按后端构建自检测试页，包含各驱动的可用性、Go 运行时版本与
// 当前隧道脚本版本；SQLite 分支会实际打开内存库查询 sqlite_version() 以确认
// 驱动可用。
func buildTestPage(b Backend) *testPage {
	switch b {
	case MySQL:
		return &testPage{
			backend:   MySQL,
			version:   versionMySQL,
			title:     "MySQL HTTP Tunnel Tester",
			heading:   "Navicat&trade;",
			subtitle:  "The gateway to your database!",
			copyright: "Navicat HTTP Tunnel (anyproxy)",
			rows: []testPageRow{
				{"[MySQL] MySQL driver available", true, "Yes (go-sql-driver/mysql)"},
				{"Go runtime version", true, runtime.Version()},
				{"Current tunnel file version", true, fmt.Sprintf("%d.%02d", versionMySQL/100, versionMySQL%100)},
			},
		}
	case Pgsql:
		return &testPage{
			backend:   Pgsql,
			version:   versionPgsql,
			title:     "PostgreSQL HTTP Tunnel Tester",
			heading:   "Navicat&trade;",
			subtitle:  "The gateway to your database!",
			copyright: "Navicat HTTP Tunnel (anyproxy)",
			rows: []testPageRow{
				{"[PostgreSQL] PostgreSQL driver available", true, "Yes (lib/pq)"},
				{"Go runtime version", true, runtime.Version()},
				{"Current tunnel file version", true, fmt.Sprintf("%d.%02d", versionPgsql/100, versionPgsql%100)},
			},
		}
	case Oracle:
		return &testPage{
			backend:   Oracle,
			version:   versionOracle,
			title:     "Oracle HTTP Tunnel Tester",
			heading:   "Oracle HTTP Tunnel",
			subtitle:  "anyproxy Oracle extension of the Navicat HTTP tunnel",
			copyright: "anyproxy Navicat HTTP Tunnel",
			rows: []testPageRow{
				{"[Oracle] Oracle driver available", true, "Yes (sijms/go-ora)"},
				{"Go runtime version", true, runtime.Version()},
				{"Current tunnel file version", true, fmt.Sprintf("%d.%02d", versionOracle/100, versionOracle%100)},
			},
		}
	default:
		libVersion := ""
		if db, err := sql.Open("sqlite", ":memory:"); err == nil {
			_ = db.QueryRow("SELECT sqlite_version()").Scan(&libVersion)
			db.Close()
		}
		rows := []testPageRow{
			{"[SQLite2] SQLite 2 database support", false, "No"},
			{"[SQLite3] SQLite3 library available", libVersion != "", "Yes (" + libVersion + ")"},
			{"Go runtime version", true, runtime.Version()},
			{"Current tunnel file version", true, fmt.Sprintf("%d.%02d", versionSQLite/100, versionSQLite%100)},
		}
		return &testPage{
			backend:   SQLite,
			version:   versionSQLite,
			title:     "SQLite HTTP Tunnel Tester",
			heading:   "SQLite HTTP Tunnel",
			subtitle:  "A Go port of the Navicat SQLite tunnel",
			copyright: "anyproxy Navicat HTTP Tunnel",
			rows:      rows,
		}
	}
}

// render 生成测试页的完整 HTML：环境自检表加连接测试表单，表单字段随后端
// 不同（SQLite 填 dbfile，其余填 host/port/login，Pgsql/Oracle 还带 db）。
func (tp *testPage) render() string {
	var b strings.Builder
	b.WriteString("<!DOCTYPE html PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\" \"http://www.w3.org/TR/html4/loose.dtd\">\n")
	b.WriteString("<html>\n<head>\n")
	b.WriteString("\t<title>" + html.EscapeString(tp.title) + "</title>\n")
	b.WriteString("\t<meta http-equiv=\"Content-Type\" content=\"text/html; charset=ISO-8859-1\">\n")
	b.WriteString(testPageStyle)
	b.WriteString(testPageScript)
	b.WriteString("</head>\n<body>\n<div id=\"page\">\n<p>\n")
	b.WriteString("\t<font class=\"Title1\">" + tp.heading + "</font><br>\n")
	b.WriteString("\t<font class=\"Title2\">" + html.EscapeString(tp.subtitle) + "</font>\n")
	b.WriteString("</p>\n<fieldset>\n\t<legend>System Environment Test</legend>\n\t<table>\n")
	b.WriteString("\t\t<tr style=\"display:none\"><td width=70%>Server installed properly</td><td class=\"TestFail\">No</td></tr>\n")
	for _, row := range tp.rows {
		class, text := "TestFail", row.text
		if row.succ {
			class = "TestSucc"
		}
		if text == "" {
			text = "No"
		}
		b.WriteString("\t\t<tr><td class=\"TestDesc\">" + html.EscapeString(row.desc) +
			"</td><td class=\"" + class + "\">" + html.EscapeString(text) + "</td></tr>\n")
	}
	b.WriteString("\t</table>\n</fieldset>\n<br>\n<fieldset>\n\t<legend>Server Test</legend>\n")
	b.WriteString("\t<form id=\"TestServerForm\" action=\"#\" onSubmit=\"return false;\">\n")
	b.WriteString("\t<input type=hidden id=\"actn\" value=\"C\">\n")
	b.WriteString("\t<table>\n")
	switch tp.backend {
	case SQLite:
		b.WriteString("\t\t<tr class=\"sqlite\"><td>Database File:</td><td><input type=text id=\"dbfile\" placeholder=\"sqlite.db\"></td></tr>\n")
	default:
		b.WriteString("\t\t<tr class=\"mysql\"><td width=\"35%\">Hostname/IP Address:</td><td><input type=text id=\"host\" placeholder=\"localhost\"></td></tr>\n")
		b.WriteString("\t\t<tr class=\"mysql\"><td>Port:</td><td><input type=text id=\"port\" placeholder=\"" + defaultPort(tp.backend) + "\"></td></tr>\n")
		if tp.backend == Pgsql {
			b.WriteString("\t\t<tr class=\"mysql\"><td>Initial Database:</td><td><input type=text id=\"db\" placeholder=\"template1\"></td></tr>\n")
		}
		if tp.backend == Oracle {
			b.WriteString("\t\t<tr class=\"mysql\"><td>Service Name / SID:</td><td><input type=text id=\"db\" placeholder=\"ORCL\"></td></tr>\n")
		}
		b.WriteString("\t\t<tr class=\"mysql\"><td>Username:</td><td><input type=text id=\"login\" placeholder=\"\"></td></tr>\n")
		b.WriteString("\t\t<tr class=\"mysql\"><td>Password:</td><td><input type=password id=\"password\" placeholder=\"\"></td></tr>\n")
	}
	b.WriteString("\t\t<tr><td></td><td><br><input id=\"TestButton\" type=\"submit\" value=\"Test Connection\" onClick=\"doServerTest()\"></td></tr>\n")
	b.WriteString("\t</table>\n\t</form>\n\t<div id=\"ServerTest\"><br></div>\n</fieldset>\n")
	b.WriteString("<p id=\"Copyright\">" + html.EscapeString(tp.copyright) + "</p>\n</div>\n</body>\n</html>\n")
	return b.String()
}

// defaultPort 返回该后端连接测试表单的默认端口：PostgreSQL 5432、
// Oracle 1521，其余（MySQL）3306。
func defaultPort(b Backend) string {
	switch b {
	case Pgsql:
		return "5432"
	case Oracle:
		return "1521"
	default:
		return "3306"
	}
}

// testPageStyle 是测试页内联的 CSS，尽量保持与 Navicat 官方隧道测试页一致的观感。
const testPageStyle = `<style type="text/css">
		body{
			margin: 30px;
			font-family: Tahoma;
			font-weight: normal;
			font-size: 14px;
			color: #222222;
		}
		table{
			width: 100%;
			border: 0px;
		}
		input{
			font-family:Tahoma,sans-serif;
			border-style:solid;
			border-color:#666666;
			border-width:1px;
		}
		fieldset{
			border-style:solid;
			border-color:#666666;
			border-width:1px;
		}
		.Title1{
			font-size: 30px;
			color: #003366;
		}
		.Title2{
			font-size: 10px;
			color: #999966;
		}
		.TestDesc{
			width:70%
		}
		.TestSucc{
			color: #00BB00;
		}
		.TestFail{
			color: #DD0000;
		}
		#page{
			max-width: 42em;
			min-width: 36em;
			border-width: 0px;
			margin: auto auto;
		}
		#host, #dbfile{
			width: 300px;
		}
		#port{
			width: 75px;
		}
		#login, #password, #db{
			width: 150px;
		}
		#Copyright{
			text-align: right;
			font-size: 10px;
			color: #888888;
		}
</style>
`

// testPageScript 是浏览器端连接测试脚本：把表单编码为 POST 发送 actn=C，
// 解析响应头中的 errno（偏移 6 处的 u32 大端）以及偏移 16 之后的错误消息
// block（getBlockStr 同时支持 1 字节长度与 0xFE+u32 两种前缀）。
const testPageScript = `<script type="text/javascript">
	function getInternetExplorerVersion(){
		var ver = -1;
		if (navigator.appName == "Microsoft Internet Explorer"){
			var regex = new RegExp("MSIE ([0-9]{1,}[\.0-9]{0,})");
			if (regex.exec(navigator.userAgent))
				ver = parseFloat(RegExp.$1);
		}
		return ver;
	}
	function setText(element, text, succ){
		element.className = (succ)?"TestSucc":"TestFail";
		element.innerHTML = text;
	}
	function getByteAt(str, offset){
		return str.charCodeAt(offset) & 0xff;
	}
	function getIntAt(binStr, offset){
		return (getByteAt(binStr, offset) << 24)+
			(getByteAt(binStr, offset+1) << 16)+
			(getByteAt(binStr, offset+2) << 8)+
			(getByteAt(binStr, offset+3) >>> 0);
	}
	function getBlockStr(binStr, offset){
		if (getByteAt(binStr, offset) < 254)
			return binStr.substring(offset+1, offset+1+binStr.charCodeAt(offset));
		else
			return binStr.substring(offset+5, offset+5+getIntAt(binStr, offset+1));
	}
	function doServerTest(){
		var version = getInternetExplorerVersion();
		if (version==-1 || version>=9.0){
			var xmlhttp = (window.XMLHttpRequest)? new XMLHttpRequest() : xmlhttp=new ActiveXObject("Microsoft.XMLHTTP");
			xmlhttp.onreadystatechange=function(){
				var outputDiv = document.getElementById("ServerTest");
				if (xmlhttp.readyState == 4){
					if (xmlhttp.status == 200){
						var errno = getIntAt(xmlhttp.responseText, 6);
						if (errno == 0)
							setText(outputDiv, "Connection Success!", true);
						else
							setText(outputDiv, parseInt(errno)+" - "+getBlockStr(xmlhttp.responseText, 16), false);
					}else
						setText(outputDiv, "HTTP Error - "+xmlhttp.status, false);
				}
			}
			var params = "";
			var form = document.getElementById("TestServerForm");
			for (var i=0; i<form.elements.length; i++){
				if (i>0) params += "&";
				params += encodeURIComponent(form.elements[i].id)+"="+encodeURIComponent(form.elements[i].value);
			}
			document.getElementById("ServerTest").className = "";
			document.getElementById("ServerTest").innerHTML = "Connecting...";
			xmlhttp.open("POST", "", true);
			xmlhttp.setRequestHeader("Content-type", "application/x-www-form-urlencoded");
			xmlhttp.setRequestHeader("Content-length", params.length);
			xmlhttp.setRequestHeader("Connection", "close");
			xmlhttp.send(params);
		}else{
			document.getElementById("ServerTest").className = "";
			document.getElementById("ServerTest").innerHTML = "Internet Explorer "+version+" is not supported, please use Internet explorer 9.0 or above, firefox, chrome or safari";
		}
	}
</script>
`
