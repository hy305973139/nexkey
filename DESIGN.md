# NEXKEY 授权中枢 — 设计与开发进度

更新：2026-12-25

## 产品定位
商业版卡密系统：管理员 + 代理商分销，卡密生成/销售/激活/验证全流程。

## 视觉
黑曜石色底色（#0a0a0f）+ 荧光青柠强调色（#c8f31d），“授权任务控制台”风格，不套常见模板。

## 技术方案
- 后端：Spring Boot 3.5、Java 21、JWT、Flyway
- 数据库：生产 MySQL 8 + Redis（Docker Compose）；本地开发 H2 + 内存缓存
- 前端：单页控制台（static/index.html），调用 /api 接口
- 仓库：https://github.com/hy305973139/nexkey （每 10 分钟自动推送，脚本 ~/workspace/custom-connectors/custom.github/bin/github_push.py）

## 功能清单（商业版）
- [ ] 管理员登录（JWT）
- [ ] 卡密批量生成（套餐/时长/数量）、列表/查询/禁用/删除/导出
- [ ] 激活绑定机器码、验证（状态/过期/绑定）、解绑/换绑
- [ ] 代理商：代理账号、余额、提卡扣费
- [ ] 套餐定价：天卡/月卡/年卡
- [ ] 订单记录、操作日志
- [ ] 统计报表：销量/收入/激活率
- [ ] API 签名验证防刷

## 开发进度
- 2026-12-25：项目骨架（pom、Dockerfile、docker-compose、application.yml、Flyway V1/V2、前端 index.html、Commercial.java）已建；首版已推送 GitHub（commit 6095747）。
- Colab 自建模型 Qwen2.5-Coder 14B 生成核心代码 9 文件 1072 行，存于 Google Drive MyDrive/nexkey-generated/，整合时需修：表名复数统一、AdminUserRepository 拆文件、补 PasswordEncoder/JJWT 配置、补卡密列表 GET 接口。
- 进行中：补齐后端代码、编译启动、验证登录→生成→激活→验证流程。

## 环境备注
- 本机无 Java/Maven/Docker，需装 JDK21 后编译；Node v24 可用。
- GitHub SSH 被代理阻断，推送走 HTTPS API + Token（已存安全存储）。
- Colab 模型：Tesla T4 15G，Qwen2.5-Coder 14B，模型文件已存 Drive MyDrive/ollama-models，恢复说明在该目录 README.txt。

## 下次继续
1. 读本文件和 README.md。
2. 检查 src 代码完整性，编译启动验证。
3. 验证通过后推送 GitHub，交付成品（控制台地址+默认账号+仓库链接）。
