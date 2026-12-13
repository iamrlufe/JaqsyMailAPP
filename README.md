<div align="center">
  <img src="resources/app-icon/jaqsy-mail-masked.png" width="88" alt="Jaqsy Mail logo">
  <h1 align="center">Jaqsy Mail</h1>
  <p><strong>Почтовый клиент с поддержкой Microsoft Exchange on-premises</strong></p>
  <p>
    <a href="https://github.com/iamrlufe/JaqsyMailAPP/issues">Сообщить о проблеме</a> ·
    <a href="CONTRIBUTING.md">Участие в разработке</a> ·
    <a href="LICENSE">Лицензия AGPL-3.0</a>
  </p>
</div>

> **Jaqsy Mail основан на [Flectar Mail](https://github.com/flectar/mail).**
> Это независимый форк: он не создаётся, не спонсируется и не поддерживается
> Flectar. Названия Flectar и Flectar Mail являются товарными знаками Flectar
> (см. [TRADEMARKS.md](TRADEMARKS.md)).

Jaqsy Mail — нативный почтовый клиент на Rust (интерфейс на Slint, письма
отображаются без WebView), с почтой, календарём и контактами в одном
приложении. Цель форка — добавить полноценную поддержку Microsoft Exchange
on-premises и выпустить клиент для iOS.

## Возможности

- Gmail, Outlook и Microsoft 365, а также IMAP, POP3, SMTP, JMAP, CalDAV и
  CardDAV — унаследовано от Flectar Mail.
- **В разработке:** Microsoft Exchange on-premises через EWS (Autodiscover,
  NTLM, Negotiate, Basic): почта, календарь, контакты, глобальная адресная
  книга.
- Платформы: Windows, macOS, Linux, Android, iOS (iPhone и iPad, iOS 17+).

## Сборка

Нужен Rust 1.95 или новее.

```sh
cargo run --release
```

Сборка для iOS (на Mac с Xcode) описана в
[platform/ios/README.md](platform/ios/README.md), подробности по остальным
платформам — в [docs/install.md](docs/install.md) и
[platform/README.md](platform/README.md).

## Лицензия

Код распространяется по лицензии GNU AGPL-3.0-only, как и исходный Flectar
Mail ([LICENSE](LICENSE), [LICENSING.md](LICENSING.md)). Исходный код любой
распространяемой сборки Jaqsy Mail должен оставаться открытым. Лицензии
сторонних компонентов — в [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) и
каталоге [LICENSES](LICENSES).

---

*Jaqsy Mail is a fork of [Flectar Mail](https://github.com/flectar/mail) that
adds Microsoft Exchange on-premises support. It is not produced, sponsored or
supported by Flectar.*
