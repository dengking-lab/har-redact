# har-redact

[English](./README.md) · [中文文档](./README.zh-CN.md) · [在线浏览器脱敏工具](https://dengking-lab.github.io/har-redact/)

**零依赖 HAR / HTTP 抓包脱敏器与精简接口提取工具**（纯 Python 3.10+ 标准库实现），内置 CLI、stdio MCP Server、可复用 Agent Skill 以及零上传浏览器本地处理工具。

## 解决什么问题

将浏览器导出的 `.har` 文件直接喂给 AI 编程助手（例如逆向或排查 API）时，极易泄露 `Authorization`、`Cookie`/`Set-Cookie`、CSRF、JWT、查询参数密钥及邮箱，同时大量静态资源与 base64 内容会严重浪费上下文 Token。`har-redact` 在本地确定性完成脱敏、去噪与接口规范化提取。

## 快速开始

```bash
# 脱敏并移除静态资源噪音，在 stderr 输出 Token 节省统计
python3 -m har_redact sanitize capture.har -o capture.sanitized.har --stats

# 提取去重后的接口摘要表格（支持中文）
python3 -m har_redact endpoints capture.har --format markdown --lang zh

# CI 门禁检查（发现未脱敏凭证时返回退出码 2）
python3 -m har_redact check tests/fixtures/sample.har

# 启动 stdio MCP Server
python3 -m har_redact mcp
```

## 许可协议

MIT © 2026 [dengking-lab](https://github.com/dengking-lab)
