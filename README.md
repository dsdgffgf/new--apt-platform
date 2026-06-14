# Pentest Platform — 全自动渗透测试平台

基于 **LangGraph 多智能体协作框架** 的自动化渗透测试平台，集成 LLM 驱动的攻击链规划、工具调度、漏洞验证和报告生成。

---

## 架构概览

```
前端 (Vue3 + Element Plus) ──→ /api/* ──→ 后端 (FastAPI + LangGraph)
                                              │
                                              ├── PostgreSQL :5432
                                              ├── Redis :6379 (session / pub-sub)
                                              └── Docker 沙箱 (PoC 隔离执行)
```

**多智能体流水线**：Planner → Executor → Post-Exploit Critic（3 节点 LangGraph 状态机，支持重规划循环和横向移动检测）

---

## 快速开始（Docker Compose）

### 前置条件

- Docker + Docker Compose v2
- DeepSeek API Key（[获取地址](https://platform.deepseek.com/api_keys)）

### 1. 克隆仓库

```bash
git clone https://github.com/dsdgffgf/new--apt-platform.git
cd new--apt-platform
```

### 2. 配置环境变量

```bash
cp backend/.env.example .env
```

编辑 `.env`，填入你的 API Key：

```ini
LLM_API_KEY=sk-your-deepseek-api-key-here   # 必填
AUTH_WHITELIST=sk-pentest-admin-token        # API 鉴权 Token，可自定义
```

### 3. 一键启动

```bash
chmod +x deploy/start.sh
./deploy/start.sh
```

脚本自动完成：环境检测 → 镜像构建 → 服务启动 → 健康检查。启动后访问：

| 服务 | 地址 |
|------|------|
| 前端界面 | http://localhost |
| 后端 API | http://localhost:8000 |
| API 文档 (Swagger) | http://localhost:8000/docs |
| WebSocket 日志 | `ws://localhost:8000/ws/logs/{task_id}` |

### 常用命令

```bash
docker compose logs -f backend    # 查看后端日志
docker compose restart backend    # 重启后端（修改 .env 后）
docker compose down               # 停止所有服务
./deploy/start.sh --offline       # 离线模式（预加载镜像）
./deploy/start.sh --no-mirror     # 不使用国内镜像源
```

---

## 本地开发（不使用 Docker）

### 后端

```bash
cd backend
pip install -r requirements.txt

# 确保 Redis 已启动（默认 localhost:6379）
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

配置方式：复制 `.env.example` 为 `.env`，编辑 `LLM_API_KEY`。SQLite 零配置自动启用。

### 前端

```bash
cd frontend
npm install
npm run dev       # Vite 开发服务器 :3000，自动代理 /api → :8000
```

---

## 核心功能

### 智能体引擎

| 节点 | 模型 | 功能 |
|------|------|------|
| **Planner** | DeepSeek Pro | 生成 JSON 攻击计划，含技术/工具/参数/依赖关系 |
| **Executor** | 无 LLM | 依赖解析 + 工具调度，每步最多 2 次重试 |
| **Critic** | DeepSeek Flash | 研判执行结果，路由决策（继续/重规划/完成/横向移动） |

守卫机制：max_iterations（默认 10）+ per-step retry budget（2 次）+ 阻塞路径自动终止

### 工具矩阵

| 工具 | 文件 | 说明 |
|------|------|------|
| **Nmap 扫描** | `tools/nmap_tool.py` | 异步子进程，参数白名单校验，XML→JSON |
| **凭证爆破** | `plugins/credential_spray.py` | SSH/MySQL 异步 + RDP 子进程，字典生成器（Top-50 弱口令 + 变形 + 键盘序列） |
| **社工钓鱼** | `plugins/spear_phishing.py` | AI 生成钓鱼邮件 + .docm 武器化文档（OLE2 VBA 注入） |
| **PoC 沙箱** | `sandbox/docker_runner.py` | Docker 9 层安全隔离（network=none, read_only, cap_drop=ALL 等），结果强制销毁 |

### 数据持久化

4 张 SQLModel 表：`tasks`（任务主表）→ `assets` / `credentials` / `vulnerabilities`（级联删除）。SQLite 零配置（开发） / PostgreSQL（生产）。

### LLM 路由

双模型回退链：主模型 3 次 tenacity 重试（指数退避 2s→4s→8s）→ 备用模型（Pro↔Flash 互换）→ 1 次重试 → LLMError。支持本地 vLLM 私有化部署。

### 前端

Vue3 + TypeScript + Element Plus，若依风格管理后台。8 个视图页面：

- **首页仪表盘** — 统计卡片 + ECharts 趋势图 + 漏洞分布饼图
- **任务大厅** — 搜索/筛选 + 分页表格
- **新建任务** — 目标/端口/模型/策略/模块配置
- **实时监控** — WebSocket 日志流 + Agent 节点状态
- **战果中心** — 资产/凭证/漏洞/钓鱼 4 标签页，密码显示/复制，PoC 弹窗
- **任务报告** — 执行摘要 + 雷达图 + 柱状图 + PDF 导出
- **作战室** — 攻击拓扑图 + 多任务矩阵 + 实时战报流
- **系统设置** — LLM 路由 + vLLM 开关 + 白名单管理

### PDF 报告

fpdf2 生成，CJK 字体自动跨平台检测（微软雅黑/宋体/PingFang/Noto Sans），封面深色背景 + 指标网格 + 资产清单 + 漏洞明细 + 攻击时间线，CONFIDENTIAL 分类标记。

---

## 项目结构

```
改良版/
├── backend/
│   ├── agents/          # LangGraph 智能体（graph / state / tools_dispatcher）
│   ├── api/routes/      # FastAPI 路由（tasks / warroom / settings / targets）
│   ├── core/            # 配置 / LLM 路由 / Redis / 日志
│   ├── db/              # SQLModel 模型 / session
│   ├── plugins/         # 凭证爆破 / 钓鱼邮件
│   ├── sandbox/         # Docker 沙箱
│   ├── tools/           # Nmap / 工具基类
│   └── data/            # SQLite 数据库 + settings.json
├── frontend/
│   └── src/
│       ├── api/         # API 调用层
│       ├── components/  # 攻击拓扑图等组件
│       ├── layouts/     # 主布局（侧边栏 + Header + 面包屑）
│       ├── router/      # 路由配置
│       └── views/       # 8 个页面视图
├── deploy/
│   ├── backend.Dockerfile
│   ├── frontend.Dockerfile
│   ├── nginx.conf
│   └── start.sh         # 一键部署脚本
└── docker-compose.yml
```

---

## 鉴权模型

Bearer Token 白名单机制。在 `.env` 中配置 `AUTH_WHITELIST`（逗号分隔多个 Token）。前端在侧边栏底部填入 Token 后，所有 API 请求携带 `Authorization: Bearer <token>`。

测试时可在 `.env` 中设置 `BYPASS_AUTH=true` 跳过鉴权（**仅限内网测试环境**）。

---

## 安全声明

本平台仅供**授权安全测试**使用。使用者须确保：
- 已获得被测目标的书面授权
- 在隔离/合法环境中运行
- 遵守当地法律法规

作者不承担任何未经授权使用导致的后果。

---

## License

MIT
