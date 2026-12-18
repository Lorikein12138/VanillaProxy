<div align="center">

<img src=".github/assets/VanillaClub-rounded-square-1024.png" alt="VanillaProxy Logo" width="128" />

# VanillaProxy

[![Go](https://img.shields.io/badge/Go-1.27.5-00ADD8.svg)](https://go.dev/)
[![React](https://img.shields.io/badge/React-19-61DAFB.svg)](https://react.dev/)
[![Ant Design](https://img.shields.io/badge/Ant_Design-6-1677FF.svg)](https://ant.design/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://hub.docker.com/r/lorikein12138/vanillaproxy)
[![License](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

**多节点代理管理面板 · 按客户端跨节点共享带宽**

</div>

## 项目概述

VanillaProxy 基于 [3x-ui](https://github.com/MHSanaei/3x-ui) 开发。你可以在一个面板中管理多台服务器上的代理入站，为客户端分发订阅，并为同一客户端在所有节点上的连接设置统一的带宽上限。

## 核心功能

- **节点管理**　集中管理本机和远程节点，查看节点状态和流量统计。
- **入站配置**　配置 VLESS、Hysteria2、VMess、Trojan、Shadowsocks 等协议，为客户端关联多个入站。
- **客户端管理**　设置流量配额和到期时间，通过订阅链接分发连接配置。
- **带宽控制**　按客户端设置跨节点共享的总带宽，也可以为特定节点单独限速。

## 共享带宽

同一客户端的多台设备、多条连接和不同协议共享同一份额度。同一物理节点上的多个入站共用该节点的上限。

假设一个客户端可以使用两条线路。你希望它在所有线路上合计最多使用 **100 Mbps**，其中节点 B 最多使用 **30 Mbps**。

在客户端的「限速」选项卡中，选择「设置总带宽上限」，将「总带宽上限」设为 `100`，节点 A 留空，节点 B 填入 `30`。策略生效后，各种连接方式对应的上限如下。

| 使用方式 | 该客户端的带宽上限 |
| --- | --- |
| 只用节点 A | 100 Mbps |
| 只用节点 B | 30 Mbps |
| 同时使用 A 和 B | 合计 100 Mbps，其中 B 最多占 30 Mbps |

如果只想限制节点 B，选择「不限总带宽」即可保留 B 的独立上限。节点上限留空或填 `0`，表示该节点只受总带宽策略约束。

## 技术栈

| 组件 | 技术 |
| --- | --- |
| 后端 | Go、Gin、GORM |
| 前端 | React、Ant Design、Vite |
| 数据库 | SQLite（默认）、PostgreSQL |
| 代理核心 | Xray-core |

## 快速部署

| 镜像仓库 | 镜像地址 |
| --- | --- |
| [Docker Hub](https://hub.docker.com/r/lorikein12138/vanillaproxy)（默认） | `lorikein12138/vanillaproxy:latest` |
| [GHCR](https://github.com/Lorikein12138/VanillaProxy/pkgs/container/vanillaproxy) | `ghcr.io/lorikein12138/vanillaproxy:latest` |

以下示例使用 Linux、Docker Compose 和默认的 SQLite 数据库。先下载 [Compose 配置](docker-compose.yml)。

```bash
mkdir -p vanillaproxy && cd vanillaproxy
curl -fsSLO https://raw.githubusercontent.com/Lorikein12138/VanillaProxy/master/docker-compose.yml
```

默认配置将面板端口 `2053` 映射到宿主机的所有网络接口。若只需本机访问，启动前将端口映射改为 `127.0.0.1:2053:2053`。代理入站和订阅服务所需的端口需按实际配置另行映射。

```bash
docker compose up -d 3xui
docker compose logs 3xui
```

首次启动时，面板会生成管理员账号和密码，并在启动日志中输出一次。在宿主机打开 [管理面板](http://127.0.0.1:2053/)，登录后立即修改密码。请勿公开包含初始凭据的日志。

## 更新

更新前请查看[镜像版本](https://hub.docker.com/r/lorikein12138/vanillaproxy/tags)，保留当前镜像和 Compose 配置，并备份数据库、证书及 ACME 数据。默认配置将这些数据保存在部署目录下的 `db/`、`cert/` 和 `acme/` 中。

在原部署目录中执行以下命令。

```bash
docker compose pull 3xui
docker compose up -d 3xui
docker compose ps
```

以上命令只更新主控容器。使用独立部署的远程节点时，请将节点同步更新至相同版本，并在面板中确认节点在线、限速策略已生效。

## 上游与许可

VanillaProxy 基于 [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui) 二次开发，采用 [GNU GPL v3](LICENSE) 许可证。版本号采用 `v<上游版本>-r<修订号>`，例如 `v3.12.0-r1` 表示基于 3x-ui 3.12.0 的第一个修订版。
