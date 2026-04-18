# cfnat-release

该仓库用于托管 `cfnat.go` 与 IP 列表，并通过 GitHub Actions 手动触发构建和发布 Release。

## 包含内容

- `cfnat.go`
- `ips-v4.txt`
- `ips-v6.txt`
- `.github/workflows/release.yml`

## 手动发布 Release

1. 推送代码到 GitHub 仓库。
2. 进入 GitHub 页面：`Actions` -> `Build and Release`.
3. 点击 `Run workflow` 手动触发。
4. 可选填写 `tag`（例如 `v1.0.0`）。不填时会自动生成时间戳标签。
5. Workflow 会交叉编译并创建/更新最新 Release。

## 构建目标

- Linux: `amd64`, `arm64`
- macOS: `amd64`, `arm64`
- Windows: `386`, `amd64`

产物命名示例：

- `cfnat-linux-amd64`
- `cfnat-darwin-arm64`
- `cfnat-windows-386.exe`

## 本地初始化并推送示例

```bash
git init
git add .
git commit -m "init cfnat release repo"
git branch -M main
git remote add origin <your-github-repo-url>
git push -u origin main
```
