# NEXKEY 授权中枢

卡密平台：管理员控制台 + 客户端激活/验证接口。黑曜石底色 + 荧光青柠强调色「授权任务控制台」风格。

## 技术栈
Spring Boot 3.5 / Java 21 / JWT / Flyway / MySQL 8 / Redis（本地开发默认 H2 + 内存缓存）

## 本地启动（H2，无需 MySQL/Redis）
```bash
export JAVA_HOME=~/workspace/tools/jdk-21.0.13.1+2
export PATH=$JAVA_HOME/bin:~/workspace/tools/apache-maven-3.9.9/bin:$PATH
mvn spring-boot:run
# 或打包后运行
mvn -DskipTests package && java -jar target/nexkey-1.0.0.jar
```
访问 http://localhost:8080 ，默认管理员：`admin / admin123`（可用环境变量 ADMIN_USERNAME / ADMIN_PASSWORD 修改，生产务必改 JWT_SECRET）。

## 生产部署（Docker Compose：MySQL 8 + Redis + 后端）
```bash
docker compose up -d --build
```
访问 http://localhost:8080

## 接口清单
| 方法 | 路径 | 说明 | 鉴权 |
|---|---|---|---|
| POST | /api/auth/login | 管理员登录，返回 JWT | 无 |
| GET | /api/stats | 统计概览 | JWT |
| POST | /api/cards/generate | 批量生成 {cardType,durationDays,quantity,remark} | JWT |
| GET | /api/cards?status=&keyword= | 卡密列表/查询 | JWT |
| POST | /api/cards/{id}/disable | 禁用 | JWT |
| POST | /api/cards/{id}/enable | 启用 | JWT |
| POST | /api/cards/{id}/unbind | 解绑机器码 | JWT |
| DELETE | /api/cards/{id} | 删除 | JWT |
| POST | /api/public/activate | 客户端激活绑定 {code,machineCode} | 无 |
| POST | /api/public/verify | 客户端验证 {code,machineCode} | 无 |

卡密格式 `NXK-XXXX-XXXX-XXXX-XXXX`，状态 UNUSED / ACTIVE / DISABLED / EXPIRED。
激活时开始计时，到期自动 EXPIRED；已绑定其他机器返回 409。

## 目录
- src/main/java/com/nexkey/NexkeyApplication.java 后端全部代码（实体/JWT/接口）
- src/main/resources/static/index.html 控制台前端
- src/main/resources/db/migration/V1__init.sql Flyway 建表
- src/main/resources/application.yml 本地(H2)与 prod(MySQL+Redis) 配置
- docker-compose.yml / Dockerfile 生产部署

## 商业版功能
- 代理商：新建/充值/禁用、折扣、代理登录（POST /api/auth/agent-login）、代理提卡扣费（POST /api/agent/draw，管理员代提 POST /api/agents/{id}/draw）
- 套餐：天卡¥5/月卡¥30/年卡¥198 预置，可新建/禁用/删除（/api/packages）
- 订单：提卡自动生成订单（GET /api/orders）
- 操作日志：GET /api/logs
- 统计报表：GET /api/report（收入/销量/订单数/激活率/套餐销量/近7天）
- 卡密导出：GET /api/cards/export?status= （CSV）
- 换绑：POST /api/cards/{id}/rebind {machineCode}；禁用/解绑同前
- API 签名防刷：/api/public/* 默认开启签名。请求头 X-Timestamp（秒，±300s）、X-Nonce（防重放）、X-Sign=HMAC-SHA256(appSecret, timestamp+nonce+code+machineCode) 十六进制。appSecret 由环境变量 APP_SECRET 设置，API_SIGN_ENABLED=false 可关闭。
