# guardmerge

`guardmerge` 是一个完全离线、仅使用 Python 3.12 标准库的授权程序差异核对工具。它读取一个合成 JSON 请求，其中包含旧程序、候选程序、字段枚举、法律输入约束、授权清单和若干公开查询，然后输出 JSON 报告。

它不会执行被审批的真实脚本、文件或进程；程序只是 JSON 描述的 DAG。

## 快速开始

在项目根目录运行：

```powershell
python -m guardmerge samples\approval_case.json
```

也可以使用启动器：

```powershell
python .\guardmerge_cli.py samples\approval_case.json --output report.json
.\guardmerge.cmd samples\equivalent_join_budget.json --strict
```

运行测试：

```powershell
python -m unittest discover -s tests -v
```

测试中包含少于六个字段的独立解释器，并对所有输入赋值和多个预算做穷举交叉核对，覆盖：

- 两个分支在汇合节点携带不同验证位；
- 验证失败后的显式备用分支；
- 预算恰好等于叶节点步数；
- 少一步导致叶节点被判定超预算、拒绝并清空签批位；
- ROBDD 符号结果、产品具体解释器和独立参考解释器三者一致；
- 环、引用不存在字段、引用未声明分支均返回输入错误。

## 退出码

- `0`：JSON 请求成功并完成分析；即使发现反例，默认也返回 `0`，报告中的 `ok` 为 `false`。
- 加 `--strict` 时，如果发现不一致或授权位缺失，退出码为 `1`，便于 CI 拦截。
- `2`：JSON、Schema、DAG、字段或分支引用等输入错误。

## 输入 JSON 总览

```json
{
  "schema": "guardmerge/1.0",
  "fields": [
    {"name": "role", "values": ["admin", "auditor", "user"]},
    {"name": "mfa", "values": ["sms", "totp"]}
  ],
  "value_order": "lexicographic",
  "absent_position": "first",
  "budget": 4,
  "manifest": {
    "required_verified": ["mfa"],
    "required_approvals": ["security"]
  },
  "legal_inputs": {
    "implications": [
      {"if": {"field": "role", "value": "admin"},
       "then": {"field": "mfa", "value": "totp"}}
    ],
    "mutex": [
      {"literals": [
        {"field": "role", "value": "auditor"},
        {"field": "region", "value": "us"}
      ]}
    ]
  },
  "programs": {
    "old": {"entry": "start", "nodes": []},
    "candidate": {"entry": "start", "nodes": []}
  },
  "queries": [
    {"id": "public-admins", "fixed": {"role": "admin"}},
    {"id": "boundary", "fixed": {"role": "admin", "mfa": "totp"}, "budget": 4}
  ]
}
```

兼容别名包括 `constraints`、`old_program`、`candidate_program`、`public`、`step_budget` 以及常见节点分支名。

## 字段和字典序

- 每个字段的状态包括“未提供”和声明的枚举值。
- JSON 中省略字段、传入 `null` 都表示未提供。
- 默认状态顺序为：未提供（`null`）在最前，枚举值按字符串字典序排序。
- 可设置：
  - `"value_order": "declared"`：使用枚举数组中的声明顺序；
  - `"absent_position": "last"`：把未提供状态放在最后。
- 输入向量按 `fields` 数组中的字段顺序比较；报告的 `analysis.state_order` 会明确给出实际顺序。

## 节点语义

所有非叶节点都必须声明两个已存在的目标分支。

### 1. 字段相等判断

```json
{
  "id": "is_admin",
  "kind": "eq",
  "field": "role",
  "value": "admin",
  "then": "next_node",
  "else": "other_node"
}
```

`value` 可以是 `null`，用于显式测试字段未提供。

### 2. 测试可信步骤留下的验证位

```json
{
  "id": "mfa_already_verified",
  "kind": "verified",
  "field": "mfa",
  "then": "allow",
  "else": "deny"
}
```

验证位只存在于当前一次程序执行中，不会从请求或外部状态读取。

### 3. 执行验证步骤

```json
{
  "id": "run_mfa",
  "kind": "verify",
  "field": "mfa",
  "step": "trusted-mfa-table",
  "table": {"totp": true, "sms": false},
  "on_success": "join",
  "on_failure": "fallback_deny"
}
```

通过条件可由以下任一声明：

- `"accept": ["totp"]` 或 `"pass_values": [...]`；
- `"table": {"totp": true, "sms": false}`；
- `"table": "table-name"`，配合顶层 `"verification_tables"`；
- 省略通过表时，所有已提供枚举值均通过。

字段缺失（`null`）永远不能通过。成功后设置该字段的当前执行验证位；失败不设置并走 `"on_failure"` 显式备用分支。

### 4. 结果叶节点

```json
{
  "id": "allow",
  "kind": "result",
  "decision": "allow",
  "approvals": ["security", "recorded"]
}
```

`decision` 可为 `allow` 或 `deny`。签批位是字符串集合，在报告中按全局位名顺序规范化输出。

## 步数预算

每进入一个节点消耗一步，叶节点也不例外。例如路径为：

```text
eq(step 1) -> verify(step 2) -> verified(step 3) -> allow leaf(step 4)
```

- `budget = 4`：叶节点正常返回；
- `budget = 3`：第 4 步进入叶节点时已经超预算，有效结果为 `deny`，签批位清空为 `[]`。

超预算时轨迹仍会包含第 `budget + 1` 个节点，并标记：

```json
{"step": 4, "node": "allow", "budget_exceeded": true,
 "declared_decision": "allow", "effective_decision": "deny"}
```

顶层 `budget` 是默认值；每个 query 可用自己的 `budget` 覆盖。未提供预算时，使用两个程序节点数的最大值，DAG 中的简单路径一定不会超过它。

## 法律输入约束

支持三类约束：

```json
{"kind": "equal", "field": "role", "value": "admin"}
```

```json
{
  "kind": "implies",
  "if": {"field": "role", "value": "admin"},
  "then": {"field": "mfa", "value": "totp"}
}
```

```json
{"kind": "mutex", "a": {"field": "role", "value": "auditor"},
 "b": {"field": "region", "value": "us"}}
```

多于两个字面量的 `"mutex"` 默认表示两两互斥（至多一个成立）。也支持：

```json
{"kind": "mutex", "fields": ["f1", "f2"]}
```

表示两个字段不能同时已提供。

## 查询和分析复用

每个 query 可固定任意字段子集：

```json
{"id": "only-admins", "fixed": {"role": "admin"}}
```

`VerificationEngine.create(case)` 只分析一次旧程序和候选程序。之后可任意次、按任意顺序调用 `run_query(query)`；查询只在共享的不可变符号结果上追加约束，查询顺序和重复查询不会改变结果。预算相关的投影结果按预算惰性缓存，缓存内容也与查询顺序无关。

## 报告中的检查

每个 query 输出三类检查：

1. `equivalence`：旧程序和候选程序的 `(decision, approval_bits)` 是否在该查询的全部合法输入上相同。
2. `required_verification`：独立检查候选是否可能 `allow`，但缺少清单要求的一个或多个验证位。
3. `required_approval`：额外检查候选 `allow` 是否缺少清单要求的签批位。

发现问题时，`witness` 包含：

- 按字段顺序字典序最小的输入；
- 该输入下两边的结果和规范化位集合；
- 旧程序逐节点轨迹 `old_trace`；
- 候选程序逐节点轨迹 `candidate_trace`；
- 缺少的验证位/签批位名称。

示例结构：

```json
{
  "id": "all-legal-inputs",
  "legal_input_exists": true,
  "checks": {
    "equivalence": {
      "ok": false,
      "status": "mismatch",
      "witness": {
        "lexicographically_minimal": true,
        "input": {"role": null, "mfa": null, "region": null},
        "old_result": {"decision": "deny", "approvals": []},
        "candidate_result": {"decision": "allow", "approvals": ["helpdesk"]},
        "old_trace": [],
        "candidate_trace": []
      }
    }
  }
}
```

如果 query 的固定字段与法律约束冲突，报告为 `legal_input_exists: false`，相关检查作为空集真空通过。

## 完整模式如何避免枚举全部赋值

完整模式使用内部 ROBDD（约简有序二叉决策图）做路径敏感的符号执行：

- 每个字段枚举状态被编码为有限个二进制变量；
- 每个字段额外有一个符号“验证位”变量；
- 相等判断、验证通过/失败、蕴含和互斥都编译成 BDD；
- DAG 边合并时对符号状态做 OR；
- 汇合节点上的不同验证位由同一个 BDD 关系精确表示，不会被错误合并；
- 授权结果和签批位按结果 BDD 比较；
- 反例通过按字段顺序逐值尝试合取来提取字典序最小输入，而不是枚举完整赋值笛卡尔积。

代码不使用 `eval`、`subprocess`、网络或真实审批路径访问。

## 样例文件

- `samples/approval_case.json`：包含约束、失败分支、候选越权、缺失验证位和预算边界查询。
- `samples/equivalent_join_budget.json`：候选与旧程序等价；汇合点持有不同验证位，并包含精确/少一步预算边界。
- `samples/invalid_cycle.json`：用于演示环的输入错误。

## 作为 Python 库使用

```python
from guardmerge import VerificationEngine, parse_case

case = parse_case(request_object)
report = VerificationEngine.create(case).run()
```

## 项目布局

```text
guardmerge/
  bdd.py            # 标准库 ROBDD
  loader.py         # JSON Schema 解析、规范化和输入错误检查
  model.py          # 类型化请求模型
  interpreter.py    # 具体解释器和逐节点轨迹
  analyzer.py       # 符号执行、差异函数和最小 witness
  verifier.py       # 查询复用和 JSON 报告
  cli.py            # JSON CLI
tests/
  test_guardmerge.py
samples/
README.md
```
