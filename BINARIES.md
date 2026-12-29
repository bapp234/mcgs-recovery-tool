# Binary assets chưa đẩy qua connector

Connector GitHub của Muse chỉ push file UTF-8, nên các binary dưới đây (font, jar, component .ui, template .bin) chưa có trên repo. Bản đầy đủ nằm trong zip phát hành nội bộ; muốn repo build được từ clone, Amelia chạy một lần trên máy Windows trong thư mục source đầy đủ:

```powershell
git init; git add -A; git commit -m "add binary assets"
git branch -M main
git remote add origin https://github.com/bapp234/mcgs-recovery-tool.git
git pull --rebase origin main; git push -u origin main
```

| File | Bytes | SHA-256 |
|---|---:|---|
| `core/linguist_336.bin` | 397802 | `7fba62bc1890537ffbfc096f8e3c4fce2dcb1d6b8969af16f6c6aa59a8a1ba01` |
| `core/typeinfo_336.bin` | 121308 | `015dab8a40187b8fef77b562901c215419bbf185805e41b1cbaf2a5db05ee674` |
| `core/jars/commons-lang3-3.18.0.jar` | 702952 | `4eeeae8d20c078abb64b015ec158add383ac581571cddc45c68f0c9ae0230720` |
| `core/jars/commons-logging-1.2.jar` | 61829 | `daddea1ea0be0f56978ab3006b8ac92834afeefbd9b7e4e6316fca57df0fa636` |
| `core/jars/gson-2.11.0.jar` | 298435 | `57928d6e5a6edeb2abd3770a8f95ba44dce45f3b23b7a9dc2b309c581552a78b` |
| `core/jars/jackcess-4.0.12.jar` | 1337927 | `ffa5e772cd92da56b5c84b3cb969fab421d8c4a7ca40922b61f895d6c0f66ac9` |
| `assets/BeVietnamPro-Bold.ttf` | 140300 | `7f738fe5c43c8872807b20e2d30d42163618de8a4daf7f48a939adac32c16847` |
| `assets/BeVietnamPro-Medium.ttf` | 135980 | `b60832bfa0fcd015158112c64d7e3fdad3b0c6287d1823f85a3103636e845268` |
| `assets/BeVietnamPro-Regular.ttf` | 132948 | `cd1ef6e9d7db28ad5cdb88a65ccbe693870e60d340b791f349d248342b4fe4c3` |
| `assets/BeVietnamPro-SemiBold.ttf` | 136736 | `bd8e27eb02720b9d91e59e4f10a90878643219f25ce6a8d9a4f06a8a88d3bb71` |
| `assets/DejaVuSans.ttf` | 759720 | `ae7b7855e115a5966d8b1b3f80f254ccc117ec86f9965e202ee2940453837280` |
| `assets/DejaVuSansMono.ttf` | 343140 | `c805f9436dbc268644c1d9584f01a601a653e028e08fd74b9b949f6cf8304d88` |
| `assets/activex/外挂版本构件/GIF/DrawGif.ui` | 178176 | `713eccf1a8b7aad2f4356a7e32f66da539c7760787841e6ce160f76881228121` |
| `assets/activex/外挂版本构件/XY曲线/XYPicture.ui` | 297984 | `b6b9125d1c6734366838933594917a842c68124580c716d04cdcdbe56f81c6af` |
| `assets/activex/外挂版本构件/二维码/DrawQRcode.ui` | 184320 | `c903a1910af837105f83bff52542bb409f4ebe85f440797c0735c5f7076c8627` |
| `assets/activex/外挂版本构件/报警条动画构件/AlarmScrollBar.ui` | 158720 | `6de393b03d99eec6cf4acbf221685b4d698088ab7b5fe6186628f033581cffe0` |
| `assets/activex/外挂版本构件/报警浏览动画构件/AlarmTableView.ui` | 281600 | `e6e0c5c2a44c6fd4717528a0de5ed6103957be85d319dc7d693f9e311984ead7` |
| `assets/activex/外挂版本构件/配方构件/DrawRecipe.ui` | 496640 | `409508719a58c569c6069083a0aa22dd38eeb61dd4e08d67c6b5211a1d75b4e7` |
| `assets/activex/外挂版本构件/键盘按钮动画构件/DrawButtonKeycode.ui` | 193536 | `a8806912a157fc721335abf451b8d35e21c33d02fe55c3db52203300edcacef9` |
