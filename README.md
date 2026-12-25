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
