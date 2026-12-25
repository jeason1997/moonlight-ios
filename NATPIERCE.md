# iPhone 上使用 NatPierce

1. Windows 端启动 Sunshine、NatPierce 和 MoonlightHelper。助手默认绑定虚拟网卡的 `10.6.22.1:45890/UDP`。
2. 打开 Moonlight 设置中的 **NatPierce · 账号与连接**。输入账号和密码，按需勾选保存密码、自动登录，点击 **登录**。登录成功后自动连接列表第一台电脑。要切换主机，选中其他电脑并点击 **连接**。也可选择 **手动输入识别码**，输入电脑端的 8 位识别码。
3. 连接 Sunshine 后自动验证并添加或更新主机。显示主机已就绪后，返回主机列表，首次使用按提示配对。已有配对可直接尝试串流。

账号和编号保存在应用偏好中。密码默认只用于当前进程中的登录和重连。勾选保存密码后点登录，密码会存入本机钥匙串。开启自动登录会同时开启保存密码，下次冷启动时连接。关闭保存密码会立即删除已存密码并关闭自动登录。退出登录也会关闭自动登录，但保留已选择保存的密码。

## 构建

在 macOS 安装 Xcode、Python 3 和符合 `natpierce-ios/go.mod` 要求的 Go。在仓库根目录执行以下命令，然后用 Xcode 打开 Moonlight.xcodeproj，选择 Moonlight 和自己的签名团队。

```sh
git submodule update --init --recursive
python3 setup-deps.py
sh build-natpierce.sh
```

在 Windows 上构建助手可执行以下命令。

```powershell
cd natpierce-ios
go build -o MoonlightHelper.exe ./cmd/moonlight-helper
```
