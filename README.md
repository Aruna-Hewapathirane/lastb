# lastb

sudo sh -c 'lastb -i -w --time-format iso > lastbcheck.txt'

sudo python3 lastb_ban.py lastbcheck6.txt --dry-run --findtime 86400 --maxretry 3
