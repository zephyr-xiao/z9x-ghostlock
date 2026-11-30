# 许可证与免责声明

## 免责声明

本项目（包括全部文档、源码、脚本与二进制）**由 AI（大语言模型）生成**，作者仅提供
测试设备与方向判断。内容可能存在事实错误、推导漏洞或安全隐患，**请自行独立验证**。

本项目涉及**内核内存破坏类漏洞利用**，属于高风险操作，可能导致设备 panic、系统服务
崩溃循环、数据损坏甚至无法开机。作者与 AI 均**不对使用本项目造成的任何直接或间接
损失承担责任**。

**本项目仅用于作者本人的个人设备**（一台自购的 iQOO Z9x / PD2353），以及仅供其他
安全研究者在**自己拥有或获得明确授权**的设备上学习参考。请勿用于任何未经授权的
设备、他人设备，或任何商业/攻击用途。使用者须自行确认其行为在所在地合法。

**使用即表示你已理解并接受上述全部风险。**

## 许可

本项目以 **MIT License** 发布，但**不附带任何担保**（详见上文免责声明）。

```
MIT License

Copyright (c) 2026 z9x-ghostlock contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## 第三方代码

- `src/core/kernelsnitch/` 整套实现源自 **lukasmaar/kernelsnitch**（NDSS'25 /
  BlackHat Asia'25 研究项目），**上游以 MIT License 发布**；本项目在其基础上做了
  5.10 / ARM64 适配。
- 其中 `futex_hash.h` 的 hash 函数包含 **Bob Jenkins**（lookup3）与
  **Jozsef Kadlecsik** 的版权代码，各自遵循其文件头声明的许可。
- vivo OTA 协议解析思路参考 `JerryTse-OSS/VIVO-OTA-Tracker`。
- 其他机型偏移表（`src/devices/` 下非 pd2353 的条目）来自上游通用偏移库，未在本机验证。
