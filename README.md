# Bookmarks

单人书签 / 导航站，跑在 Cloudflare Workers + D1 上。无构建步骤、无第三方依赖，一个 `worker.js` 同时提供页面和 API。

**在线演示**：https://links.iliy.net/（公开只读，编辑需登录，演示站不提供密码）

![界面截图（内容已隐藏）](screenshot.png)

## 一键部署

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/iliyz/bookmarks)

点按钮按提示授权即可：自动创建 Worker 和 D1 数据库。部署完成后打开站点，点右上角登录图标，首次会让你设置编辑密码（至少 8 位），然后就能添加书签了。想绑自己的域名，在 Cloudflare 控制台 Workers → marks → Settings → Domains & Routes 里添加。

## 功能

- 多分页（顶部标签），每页可设 Public / Private，Private 页未登录完全不可见（服务端过滤）
- 左侧分类栏，书签卡片（首字母色块 + 网站 favicon），每页可选分类视图或瀑布流
- 书签增删改、移动分类、拖拽排序，最多 3 个标签 + 描述
- 站内搜索（标题 / URL / 描述 / 标签），亮 / 暗主题
- 导入 / 导出：完整 JSON（含分页结构）和浏览器书签 HTML，导入自动合并同名分类
- WebDAV 备份：手动备份 + 每日 / 每周自动备份（Cron 每天北京时间 03:00 检查），备份文件可通过导入恢复
- 单密码登录：PBKDF2 哈希存储，会话 Cookie 30 天，改密码会踢掉其他设备
- 顶栏左上角红 / 黄 / 蓝三圆是隐藏入口：红 = 设置，黄 = 亮暗切换，蓝 = 搜索；设置里可隐藏顶栏右侧常规图标，只留三圆

## 手动部署（可选）

装好 [Wrangler](https://developers.cloudflare.com/workers/wrangler/) 并 `wrangler login` 后：

```bash
wrangler d1 create marks-db   # 把输出的 database_id 填进 wrangler.toml
wrangler deploy
```

首次访问时按提示设置密码即可，数据表会自动创建。更新就是改完 `worker.js` 再 `wrangler deploy`，不会重置密码和数据。

删除前先在设置里导出 JSON 备份；彻底移除只需在 Cloudflare 控制台删掉 Worker 和 D1 数据库。
