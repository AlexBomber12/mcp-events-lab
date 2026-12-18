# Обновление MCP Events Lab на SERVER

Инструкция для будущего согласованного окна. Команды выполняет оператор прямо на SERVER в одной сессии Bash. До успешного обновления не подключайте публичный маршрут. Не используйте SERVER для автотестов. Нужны Docker Compose v2, git, sudo, Python 3 и sqlite3. Не используйте shell с трассировкой, не публикуйте .env, полный inspect, вывод compose config и резервные копии.

## 1. Проверка без изменений

```bash
cd /home/alexey/mcp-events-lab || exit 1
set -euo pipefail
set +x
umask 077
git status --short
git rev-parse HEAD
git remote get-url origin
docker compose version
docker compose ps
curl -fsS http://127.0.0.1:18080/ready
cid=$(docker compose ps -q lab)
test -n "$cid"
mount=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$cid")
test -n "$mount" && sudo test -f "$mount/lab.db" || exit 1
docker port "$cid" 8080
test -f .env
test -z "$(git status --porcelain)"
test "$(git rev-parse HEAD)" = c06e66cb909740756fa8528d89a619baec886dcb
```

Сверьте репозиторий AlexBomber12/mcp-events-lab и привязку 127.0.0.1:18080. Проверьте владельца данных и адрес в политике MCP Alexey. При несовпадении остановитесь. Команды предполагают исходный Compose, один контейнер и файл .env с обычными строками KEY=value без export и многострочных значений. Не меняйте имя проекта. Убедитесь, что переменные LAB_* не переопределены в оболочке.

## 2. Сохранение старой версии

```bash
if compgen -e | grep '^LAB_' >/dev/null; then exit 1; fi
git fetch origin main
read -r -p 'Проверенный SHA из успешного Actions: ' sha
test "$(git rev-parse origin/main)" = "$sha"
bak=$(mktemp -d "$HOME/mcp-lab-backup.XXXXXXXX")
chmod 600 .env
cp -p .env compose.yaml "$bak/"
git rev-parse HEAD > "$bak/commit"
old="mcp-events-lab:rollback-$(date -u +%Y%m%d%H%M%S)"
docker image tag "$(docker inspect -f '{{.Image}}' "$cid")" "$old"
printf '%s\n' "$old" > "$bak/image"
printf '%s\n' "$bak"
docker compose stop lab
test "$(docker inspect -f '{{.State.Running}}' "$cid")" = false
sudo sqlite3 -readonly "$mount/lab.db" 'PRAGMA integrity_check'
sudo tar -C "$mount" -cpf - . > "$bak/data.tar"
tar -tf "$bak/data.tar" | grep -Fx './lab.db'
(cd "$bak" && sha256sum data.tar > data.sha256 && sha256sum -c data.sha256)
```

Продолжайте только при результате ok. Запишите путь bak в закрытом месте. Храните резервную копию на защищённом носителе. Архив содержит данные, а исходный .env содержит ключи. Никогда не выполняйте down -v. Не запускайте две версии одновременно.

## 3. Явное назначение прежнего владельца

Новая версия требует LAB_AUTH_MODE. Скопируйте настройки, сохраняя исходные LAB_KEY и LAB_TOKEN только на время автономной команды. Введите точный разрешённый email скрыто. Не вставляйте его в историю команд. Временный файл записывается атомарно.

```bash
git merge --ff-only "$sha"
python3 - <<'PY'
from pathlib import Path
import getpass, os, re
p=Path(".env")
lines=p.read_text().splitlines()
for name in ["LAB_KEY","LAB_TOKEN"]:
    assert sum(line.startswith(name+"=") for line in lines)==1
assert not any(line.startswith(("LAB_AUTH_MODE=","LAB_CF_")) for line in lines)
email=getpass.getpass("Адрес из политики Access: ")
assert re.fullmatch(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+",email)
lines.extend(["LAB_AUTH_MODE=cloudflare",
 "LAB_CF_ISSUER=https://alexbomber.cloudflareaccess.com",
 "LAB_CF_AUDIENCE=95513778d0a3cb8e8f963483c4989480ae0db7524af1f8f597cba5e30bbe5e09",
 "LAB_CF_ALLOWED_EMAIL="+email])
with open(".env.access-tmp","x") as f:
    f.write("\n".join(lines)+"\n")
os.replace(".env.access-tmp",p)
PY
docker compose build lab
docker compose run --rm --no-deps lab --bind-cloudflare
sudo sqlite3 -readonly "$mount/lab.db" 'SELECT count(*) FROM access_binding'
```

Ожидается одна строка. Команда завершается без HTTP и фонового исполнителя. Она проверяет расшифровку подписок, отсутствие чужих записей и сохраняет старое пространство владельца для указанного профиля Access. Действующие записи не переписываются. При ошибке не подбирайте ключ и не удаляйте строки. Проверьте том, исходный файл и состояние привязки. Без явного согласования не передавайте данные новому владельцу.

## 4. Запуск без старого токена

При старте исполнитель сразу возобновляет отложенные отправки, даже без активного сеанса OAuth. До запуска убедитесь, что это разрешено. Для немедленной отмены см. раздел 6.

```bash
sed -i '/^LAB_TOKEN=/d' .env
chmod 600 .env
docker compose up -d --force-recreate --no-build --pull never --wait lab
test "$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/data"}}{{.Source}}{{end}}{{end}}' "$(docker compose ps -q lab)")" = "$mount"
curl -fsS http://127.0.0.1:18080/health
curl -fsS http://127.0.0.1:18080/ready
for h in 'Authorization: Bearer synthetic' 'Cf-Access-Jwt-Assertion: invalid' 'CF-Access-Authenticated-User-Email: fake@example.invalid'; do
  test "$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H "$h" http://127.0.0.1:18080/mcp)" = 401
done
test "$(curl -sS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18080/mcp)" = 401
docker compose logs --tail 30 lab
```

Готовность подтверждает доступ к SQLite. Она не доказывает доступность JWKS. При 503 проверьте DNS, время, TLS и исходящий HTTPS к alexbomber.cloudflareaccess.com/cdn-cgi/access/certs. Подождите 30 секунд перед повтором. Не переключайте режим автоматически.

## 5. Будущий туннель и реальная авторизация

Только после отдельного разрешения подключите выделенный Cloudflare Tunnel к mcp-events.alexbomber.com. Для cloudflared на хосте укажите http://127.0.0.1:18080. В контейнере с обычной сетью loopback относится к самому контейнеру. На Linux можно запустить доверенный выделенный коннектор с сетью host и тем же адресом либо включить его в изолированную сеть Compose и использовать http://lab:8080. Второй вариант требует согласованного подключения к этой сети. Не открывайте порт на LAN. Сохраните исходный Host mcp-events.alexbomber.com и ограничьте маршрут /mcp. Служебные проверки оставьте локальными. Метаданные OAuth обслуживает Access. Дополнительный nginx не нужен.

Проверьте извне без учётных данных ответ 401 и предоставленный Access адрес защищённых метаданных. Убедитесь, что Managed OAuth, динамическая регистрация, политика одного пользователя и возврат https://chatgpt.com/connector_platform_oauth_redirect действуют. Не добавляйте обходы для localhost. Подключите плагин в Work, выполните настоящий вход и проверьте tools/list и events/list. Повторите в Dot. Не копируйте JWT из клиента. После первого успешного входа проверьте только наличие привязки командой `sudo sqlite3 -readonly "$mount/lab.db" 'SELECT subject IS NOT NULL FROM access_binding'`. Ожидается 1. После обновления токена проверьте чтение той же задачи. При 403 проверьте email, смену субъекта, Host и Origin. Не отключайте защиты. Далее выполните [опыты A–G](live-experiment.md). До наблюдений совместимость неизвестна.

## 6. Остановка, отзыв и возврат

При отзыве политики или смене владельца немедленно остановите lab. JWT и политика не отменяют уже разрешённую доставку. Запрос в пути мог быть принят. Не возобновляйте работу с чужим профилем. Для отмены **всех** подписок после отдельного решения владельца на остановленной базе сохраните свежий снимок и выполните

```bash
docker compose stop lab
sudo sqlite3 "$mount/lab.db" <<'SQL'
.bail on
BEGIN IMMEDIATE;
UPDATE deliveries SET state='cancelled' WHERE state='queued';
DELETE FROM subs;
COMMIT;
SQL
```

Для отката приложения отключите внешний маршрут, остановите контейнер, сохраните свежую копию тома и проверьте идентичность владельца. Используйте сохранённый путь bak. Если привязка выполнена, отмените её текущей версией. Если привязка не создавалась, пропустите только автономную команду и подготовку rollback.env.

```bash
docker compose stop lab
grep -v '^LAB_TOKEN=' .env > "$bak/rollback.env"
grep '^LAB_TOKEN=' "$bak/.env" >> "$bak/rollback.env"
docker compose --env-file "$bak/rollback.env" run --rm --no-deps lab --unbind-cloudflare
cp -p "$bak/.env" .env
old=$(cat "$bak/image")
git switch --detach "$(cat "$bak/commit")"
LAB_IMAGE="$old" docker compose up -d --force-recreate --no-build --pull never --wait lab
curl -fsS http://127.0.0.1:18080/ready
```

Старый образ принимает Bearer. Оставьте его локальным и не публикуйте маршрут. Для повторного перехода вернитесь к проверенной ветке main после остановки. Если том повреждён, не накладывайте архив поверх действующего SQLite. Проверьте `(cd "$bak" && sha256sum -c data.sha256)`, распакуйте в новый пустой защищённый каталог, проверьте integrity_check, восстановите в отдельный пустой том с прежними UID/GID и согласуйте выбор тома перед запуском. Сверьте отозванные подписки и неизвестные результаты доставки. Старый снимок может потерять новые ответы и повторить события.
