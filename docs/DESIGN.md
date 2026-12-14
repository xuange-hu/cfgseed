# cfgseed — 设计说明

## 判定边界

- Only newly introduced agent config files are in scope — a pre-existing config is a separate review problem.
- Remote loader = shell fetch (curl/wget) piped to interpreter, or package runner (npx/uvx) pointed at an external target.
- Path escape compares the config-declared target against the workspace root; '..' and absolute paths are flagged.
- Obfuscated URL detection is deliberately independent of CS001 so both signals can fire on the same line.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

render_text 与 render_json 只消费同一个 Report 对象；规则选择、排序、严重度过滤
全部在 audit 阶段完成。格式化函数禁止二次筛选。

## 静默可见

零 finding 时必须写一条 note。输入解析失败写 errors。
