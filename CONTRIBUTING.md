# 参与贡献

通过 [Issues](https://github.com/Sam-Lumina/soho-network-rules/issues) 报告误拦、路由或兼容问题。请提供客户端版本、公开目标域名、实际行为和预期结果。

提交 Pull Request 时请说明改动、验证结果及外部材料的来源和许可。提交者应拥有贡献所需权利。原创贡献合并前须明确许可，涉及未来商业再授权时另行取得贡献者书面同意。提交 PR 本身不会转移版权。

合并前运行 `python tools/build_configs.py --check` 与 `python tools/check_release.py --staged`。Stable 由维护者审核后手动部署。

依赖订阅节点命名的 Windows 链式转发由本机扩展脚本维护。修改时，用真实订阅在独立 Mihomo 实例里验证跳板和最终出口，并检查三份 Stable 产物的字节是否一致。
