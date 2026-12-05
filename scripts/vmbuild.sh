#!/bin/sh
# Запуск сборки и тестов на сборочной Linux-машине по SSH. На машину попадает
# только закоммиченное (git archive HEAD). Хост берётся из SNIQ_VM_HOST
# (алиас ssh или user@host), по умолчанию алиас из ~/.ssh/config.
#   scripts/vmbuild.sh test      юнит-тесты и санитайзеры
#   scripts/vmbuild.sh e2e       сборка и подсказка для e2e (нужен root на машине)
#   scripts/vmbuild.sh cross     крестовые сборки 10 архитектур
#   scripts/vmbuild.sh release   релизные архивы
#   scripts/vmbuild.sh fetch     забрать release/ с машины в ./dist
set -e
HOST=${SNIQ_VM_HOST:?set SNIQ_VM_HOST user@host}
CMD=${1:-test}
REMOTE='~/sniq/build-head'

case $CMD in
test)
	git archive HEAD | ssh "$HOST" "rm -rf $REMOTE && mkdir -p $REMOTE && tar --warning=no-timestamp -x -C $REMOTE && find $REMOTE -exec touch {} +"
	ssh "$HOST" "cd $REMOTE && make -j\$(nproc) && make test && make sanitize"
	;;
e2e)
	git archive HEAD | ssh "$HOST" "rm -rf $REMOTE && mkdir -p $REMOTE && tar --warning=no-timestamp -x -C $REMOTE && find $REMOTE -exec touch {} +"
	ssh "$HOST" "cd $REMOTE && make -j\$(nproc) && make tools && make test && make sanitize"
	echo "e2e требует root на машине: ssh $HOST, затем sudo sh $REMOTE/tests/e2e.sh"
	;;
release)
	git archive HEAD | ssh "$HOST" "rm -rf $REMOTE && mkdir -p $REMOTE && tar --warning=no-timestamp -x -C $REMOTE && find $REMOTE -exec touch {} +"
	ssh "$HOST" "cd $REMOTE && scripts/release.sh"
	;;
fetch)
	mkdir -p dist
	scp -q "$HOST:$REMOTE/release/*.tar.gz" "$HOST:$REMOTE/release/sha256sum.txt" dist/
	ls -la dist/
	;;
*)
	echo "unknown command: $CMD" >&2
	exit 2
	;;
esac
