# authwatch

SSH `auth.log` dosyasında **kaba kuvvet (brute force)**, **parola püskürtme (spray)** ve en önemlisi
**başarısız denemelerden sonra başarılı giriş (olası ele geçirme)** arar. Sadece okur; ağa bağlanmaz,
IP engellemez. Sadece standart kütüphane.

## Kullanım

```
python authwatch.py samples/auth.log --year 2026
python authwatch.py /var/log/auth.log --esik 8 --pencere 5
```

Syslog satırlarında yıl olmadığı için `--year` verilir (varsayılan: bu yıl).
Çıkış kodu: `0` uyarı yok, `1` uyarı var, `2` hata.

## Tespitler

| Tür | Anlamı |
|---|---|
| COMPROMISE | Bir IP eşik kadar (varsayılan 5) başarısız denedi, sonra giriş yaptı: hemen incele (1-2 yazım hatası uyarı vermez) |
| BRUTE-FORCE | Aynı IP pencere içinde eşik kadar başarısız denedi |
| SPRAY | Aynı IP çok sayıda farklı kullanıcıyı denedi |

## Sınırlar

Sadece OpenSSH `sshd` mesaj biçimini tanır. Örnek log sahte (belgeleme amaçlı IP aralıkları) verilerdir.
Yavaş ve dağıtık saldırılar (çok IP, düşük hız) eşiğe takılmayabilir.

## Test

```
python -m unittest discover -s tests
```
