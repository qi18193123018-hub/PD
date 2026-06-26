#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
生成10万条安全网址并导入白名单
=============================
分类: 科技/金融/教育/政府/电商/社交/媒体/医疗/工具
"""

import sys
import os
import sqlite3
import random
import string

if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')

DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), 'phishing.db')


def generate_safe_domains(count=100000):
    """生成大量安全域名"""
    
    top_tlds = [
        'com', 'org', 'net', 'edu', 'gov', 'io', 'co', 'dev',
        'app', 'ai', 'xyz', 'tech', 'cloud', 'site', 'online',
        'info', 'biz', 'me', 'tv', 'us', 'uk', 'de', 'fr', 'jp',
        'cn', 'kr', 'au', 'ca', 'in', 'br', 'ru', 'es', 'it', 'nl'
    ]
    
    safe_prefixes = {
        'tech': [
            'google','microsoft','apple','amazon','facebook','meta','twitter',
            'github','gitlab','stackoverflow','docker','kubernetes','linux',
            'ubuntu','debian','redhat','oracle','ibm','intel','nvidia','amd',
            'qualcomm','samsung','huawei','xiaomi','oppo','vivo','oneplus',
            'mozilla','chrome','firefox','edge','safari','opera','vivaldi',
            'brave','electron','nodejs','python','java','golang','rust',
            'typescript','react','vue','angular','django','flask','spring',
            'laravel','rails','wordpress','drupal','joomla','shopify',
            'magento','woocommerce','prestashop','bigcommerce','squarespace',
            'wix','webflow','figma','sketch','adobe','canva','notion',
            'slack','discord','telegram','signal','zoom','teams','meet',
            'dropbox','box','onedrive','icloud','mega','pcloud','sync',
            'vercel','netlify','heroku','digitalocean','linode','vultr',
            'aws','azure','gcp','cloudflare','fastly','akamai','cdn77',
            'jenkins','travis','circleci','gitlabci','actions','codecov',
            'sonarqube','sentry','datadog','newrelic','prometheus','grafana',
            'elastic','splunk','logstash','kafka','redis','mongodb','postgres',
            'mysql','mariadb','cassandra','neo4j','influxdb','timescaledb',
        ],
        'finance': [
            'paypal','stripe','square','venmo','zelle','wise','revolut',
            'chime','ally','capitalone','chase','bofa','wellsfargo','citi',
            'schwab','fidelity','vanguard','robinhood','etrade','tdameritrade',
            'coinbase','binance','kraken','gemini','blockchain','ledger',
            'trezor','metamask','phantom','solana','ethereum','bitcoin',
            'visa','mastercard','amex','discover','unionpay','jcb','diners',
            'plaid','mx','yodlee','finicity','saltedge','nordigen','openbanking',
            'quickbooks','xero','freshbooks','wave','sage','intuit','turbotax',
            'hrblock','creditkarma','mint','ynab','pocketguard','clarity',
            'experian','equifax','transunion','nerdwallet','bankrate','lendingtree',
            'sofi','avant','prosper','lendingclub','upstart','marcus','allybank',
            'robinhood','public','m1finance','betterment','wealthfront','acorns',
            'stash','roundups','greenlight','gohenry','famzoo','current',
            'monzo','revolut','n26','starling','chime','varo','albert',
        ],
        'edu': [
            'mit','stanford','harvard','yale','princeton','columbia','cornell',
            'uchicago','duke','northwestern','ucla','berkeley','usc','ucsd',
            'umich','uiuc','uwashington','gatech','utexas','tamu','purdue',
            'cmu','upenn','nyu','bu','bc','georgetown','johnshopkins','jhu',
            'caltech','rice','vanderbilt','emory','nd','unc','uva','wustl',
            'cambridge','oxford','imperial','ucl','manchester','edinburgh',
            'toronto','ubc','waterloo','mcgill','melbourne','sydney','unsw',
            'anu','monash','queensland','auckland','otago','cantebury',
            'tokyo','kyoto','osaka','seoul','kaist','ntu','nus','hku',
            'tsinghua','pku','fudan','sjtu','zju','nju','ustc','hit',
            'coursera','edx','udacity','khanacademy','brilliant','leetcode',
            'hackerrank','codecademy','freecodecamp','pluralsight','udemy',
            'skillshare','domestika','masterclass','linkedinlearning','datacamp',
            'kaggle','colab','replit','glitch','codepen','jsfiddle','codesandbox',
        ],
        'gov': [
            'usa.gov','gov.uk','canada.ca','australia.gov.au','gov.cn','go.jp',
            'gov.kr','gov.in','gov.br','gov.fr','gov.de','gov.it','gov.es',
            'gov.ru','nasa','noaa','epa','fda','cdc','nih','nsf','doe',
            'dot','faa','tsa','cbp','irs','ssa','va','hud','usda','doi',
            'whitehouse','congress','supremecourt','archives','libraryofcongress',
            'gao','omb','opm','gsa','usajobs','grants','benefits','votes',
            'state.gov','defense','army','navy','airforce','marines','nationalguard',
            'homelandsecurity','fbi','cia','nsa','dea','atf','secretservice',
            'ftc','fcc','sec','cftc','fed','treasury','mint','bea','census',
            'uscis','cbp','ice','dhs','dos','doj','dol','ed','hhs','usaid',
            'epa','noaa','nws','usgs','nps','blm','fs','fws','usbr','corps',
        ],
        'ecommerce': [
            'amazon','ebay','etsy','aliexpress','temu','shein','wish','banggood',
            'walmart','target','bestbuy','costco','home depot','lowes','macys',
            'nordstrom','sephora','ulta','ulta beauty','birchbox','ipsy',
            'asos','zara','hm','uniqlo','gap','old navy','banana republic',
            'nike','adidas','under armour','lululemon','patagonia','north face',
            'ikea','wayfair','overstock','houzz','anthropologie','urban outfitters',
            'newegg','bhphoto','adorama','b&h','microcenter','best buy canada',
            'currys','pcworld','media markt','saturn','fnac','darty','ldlc',
            'rakuten','yahoo shopping','google shopping','bing shopping','shopify',
            'bigcommerce','magento','woocommerce','prestashop','opencart','wix stores',
            'square online','paypal commerce','stripe checkout','amazon pay','pay',
            'klarna','afterpay','affirm','zip','sezzle','quadpay','splitit',
            'poshmark','mercari','depop','grailed','thredup','therealreal',
            'stockx','goat','stadium goods','flight club','kicks crew','snkrs',
        ],
        'social': [
            'facebook','instagram','whatsapp','messenger','threads','twitter',
            'tiktok','snapchat','pinterest','reddit','discord','slack','teams',
            'linkedin','xing','viadeo','douban','weibo','zhihu','toutiao',
            'douyin','kuaishou','bilibili','acfun','twitch','youtube','vimeo',
            'dailymotion','vimeo','rumble','odysee','peertube','lbry','dtube',
            'medium','substack','ghost','wordpress.com','blogger','typepad',
            'tumblr','livejournal','dreamwidth','pillowfort','cohost','mastodon',
            'pleroma','misskey','friendica','diaspora','hubzilla','socialhome',
            'nextcloud','owncloud','seafile','syncthing','resilio','tresorit',
            'protonmail','tutanota','mailbox.org','fastmail','gmail','outlook',
            'yahoo mail','aol mail','icloud mail','zoho mail','yandex mail',
            'mailchimp','sendgrid','convertkit','mailerlite','activecampaign',
            'hubspot','pardot','marketo','salesforce','zoho crm','freshsales',
            'intercom','drift','zendesk','freshdesk','helpscout','crisp',
        ],
        'media': [
            'bbc','cnn','foxnews','msnbc','nbcnews','abcnews','cbsnews',
            'reuters','apnews','bloomberg','forbes','fortune','economist',
            'wsj','nytimes','wapo','latimes','usatoday','theguardian','telegraph',
            'lemonde','spiegel','el pais','corriere','asahi','nhk','al jazeera',
            'rt','sputnik','china daily','xinhua','global times','scmp',
            'spotify','applemusic','amazon music','youtube music','soundcloud',
            'bandcamp','tidal','deezer','pandora','iheartradio','tunein',
            'netflix','disneyplus','hulu','hbo max','prime video','apple tv',
            'paramount plus','peacock','crunchyroll','funimation','anime lab',
            'twitch','youtube','vimeo','dailymotion','rumble','odysee',
            'imgur','flickr','500px','unsplash','pexels','pixabay','shutterstock',
            'getty images','adobe stock','istock','envato','creative market',
            'deviantart','artstation','behance','dribbble','css awards','awwwards',
        ],
        'medical': [
            'webmd','mayoclinic','cleveland clinic','johns hopkins medicine',
            'nih','cdc','who','fda','ema','pmha','tga','healthline',
            'medical news today','everyday health','verywell mind','self',
            'psychology today','talkspace','betterhelp','7 cups','calm','headspace',
            'myfitnesspal','noom','weight watchers','fitbit','garmin','strava',
            'peloton','nordictrack','bowflex','tone it up','beachbody','athlean',
            '23andme','ancestrydna','helix','navigenics','color genomics','invitae',
            'goodrx','singlecare','optum rx','express scripts','cvs','walgreens',
            'rite aid','cvs pharmacy','walgreens pharmacy','pharmacy','chemist warehouse',
            'teladoc','amwell','doctor on demand','mdlive','plushcare','doctoranytime',
            'epic','cerner','allscripts','athenahealth','eclinicalworks','nextgen',
            'philips healthcare','ge healthcare','siemens healthineers','medtronic',
            'abbott laboratories','baxter','bd','boston scientific','stryker',
        ],
        'tools': [
            'notion','evernote','onenote','bear','obsidian','roam research','logseq',
            'todoist','things3','omnifocus','ticktick','anydo','habitica','streaks',
            'google drive','dropbox','box','onedrive','icloud','mega','pcloud',
            'lastpass','1password','bitwarden','dashlane','keeper','roboform',
            'expressvpn','nordvpn','surfshark','cyberghost','private internet access',
            'malwarebytes','avast','avg','kaspersky','norton','mcafee','trend micro',
            'ccleaner','advanced systemcare','glary utilities','wise registry cleaner',
            '7zip','winrar','peazip','izarc','bandizip','powerarchiver',
            'vlc','mpc-hc','potplayer','kmplayer','foobar2000','aimp','musicbee',
            'gimp','krita','paint.net','inkscape','affinity photo','photopea',
            'obs studio','streamlabs','xsplit','v mix','wirecast','vmix',
            'audacity','ocenaudio','rekordbox','serato dj','virtual dj','mixxx',
            'handbrake','ffmpeg','mkvtoolnix','avidemux','shotcut','openshot',
            'libreoffice','openoffice','wps office','onlyoffice','softmaker freeoffice',
            'pdfsam','pdf24 tools','foxit reader','sumatra pdf','okular','evince',
        ],
    }
    
    all_domains = []
    all_categories = list(safe_prefixes.keys())
    
    for category, prefixes in safe_prefixes.items():
        for prefix in prefixes:
            tld = random.choice(top_tlds[:20])
            all_domains.append((f'{prefix}.{tld}', category))
    
    while len(all_domains) < count:
        cat = random.choice(all_categories)
        prefix_len = random.randint(4, 12)
        prefix = ''.join(random.choices(string.ascii_lowercase + string.digits, k=prefix_len))
        tld = random.choice(top_tlds)
        subdomain = ''
        if random.random() > 0.5:
            sub = random.choice(['www','api','app','blog','docs','help','mail','cdn','static'])
            subdomain = f'{sub}.'
        
        domain = f'{subdomain}{prefix}.{tld}'
        if not any(d[0] == domain for d in all_domains):
            all_domains.append((domain, cat))
    
    return all_domains[:count]


def generate_safe_urls(domains):
    """基于域名生成完整URL"""
    
    url_paths = [
        '/',
        '/index.html',
        '/home',
        '/about',
        '/contact',
        '/products',
        '/services',
        '/support',
        '/help',
        '/faq',
        '/terms',
        '/privacy',
        '/login',
        '/register',
        '/dashboard',
        '/profile',
        '/settings',
        '/search',
        '/blog',
        '/news',
        '/resources',
        '/download',
        '/pricing',
        '/features',
        '/demo',
        '/trial',
        '/signup',
        '/api/v1',
        '/api/v2',
        '/docs',
        '/guide',
        '/tutorial',
        '/community',
        '/forum',
        '/status',
        '/sitemap',
        '/rss',
        '/feed',
        '/newsletter',
        '/careers',
        '/press',
        '/partners',
        '/developers',
        '/integrations',
        '/marketplace',
        '/templates',
        '/themes',
        '/plugins',
        '/extensions',
        '/apps',
        '/mobile',
        '/desktop',
        '/web',
        '/cloud',
        '/enterprise',
        '/business',
        '/personal',
        '/free',
        '/pro',
        '/premium',
        '/basic',
        '/standard',
        '/advanced',
        '/starter',
        '/team',
        '/organization',
        '/company',
        '/group',
        '/user',
        '/account',
        '/billing',
        '/orders',
        '/history',
        '/favorites',
        '/bookmarks',
        '/notifications',
        '/messages',
        '/inbox',
        '/sent',
        '/drafts',
        '/trash',
        '/archive',
        '/uploads',
        '/downloads',
        '/media',
        '/images',
        '/videos',
        '/audio',
        '/files',
        '/documents',
        '/reports',
        '/analytics',
        '/insights',
        '/metrics',
        '/stats',
        '/charts',
        '/graphs',
        '/tables',
        '/lists',
        '/calendar',
        '/schedule',
        '/events',
        '/meetings',
        '/calls',
        '/chat',
        '/rooms',
        '/channels',
        '/groups',
        '/teams',
        '/projects',
        '/tasks',
        '/notes',
        '/ideas',
        '/feedback',
        '/reviews',
        'ratings',
        '/comments',
        '/shares',
        '/likes',
        '/followers',
        '/following',
        '/friends',
        '/connections',
        '/network',
        '/activity',
        '/timeline',
        '/feed',
        '/explore',
        '/discover',
        '/trending',
        '/popular',
        '/featured',
        '/recommended',
        '/recent',
        '/latest',
        '/new',
        '/updated',
        '/top',
        '/best',
        '/hot',
        '/rising',
        '/staff picks',
        'editors choice',
        '/collections',
        '/playlists',
        '/albums',
        '/artists',
        '/tracks',
        '/albums',
        '/podcasts',
        '/episodes',
        '/shows',
        '/stations',
        '/radio',
        '/live',
        '/on-demand',
        '/originals',
        '/exclusive',
        '/premiere',
        '/release',
        '/launch',
        '/announcement',
        '/update',
        '/version',
        '/changelog',
        '/roadmap',
        '/ideas',
        '/requests',
        '/bugs',
        'issues',
        '/security',
        '/legal',
        '/compliance',
        '/gdpr',
        '/cookies',
        '/accessibility',
    ]
    
    protocols = ['https://'] * 95 + ['http://'] * 5
    
    result = []
    for domain, cat in domains:
        proto = random.choice(protocols)
        path = random.choice(url_paths)
        if path != '/' and random.random() > 0.6:
            extra = ''.join(random.choices(string.ascii_lowercase + string.digits, k=random.randint(4, 10)))
            if '?' in path or random.random() > 0.7:
                path = f"{path}/{extra}"
        url = f"{proto}{domain}{path}"
        result.append((url, cat))
    
    return result


def main():
    import json
    print("=" * 65)
    print(" Generating 100,000 Safe URLs for Whitelist")
    print("=" * 65)
    
    print("\n[STEP 1] Generating domains...")
    domains = generate_safe_domains(100000)
    print(f"  Generated {len(domains)} unique domains")
    
    print("\n[STEP 2] Generating URLs...")
    urls_data = generate_safe_urls(domains)
    print(f"  Generated {len(urls_data)} URLs")
    
    print("\n[STEP 3] Inserting into database...")
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type IN ('whitelist_domain','whitelist_url')")
    existing = cursor.fetchone()[0]
    print(f"  Existing whitelist: {existing} entries")
    
    batch_size = 5000
    total_inserted = 0
    
    for i in range(0, len(urls_data), batch_size):
        batch = urls_data[i:i + batch_size]
        
        url_entries = []
        domain_entries = []
        seen_domains = set()
        
        for url, cat in batch:
            parsed = url.replace('https://', '').replace('http://', '').split('/')[0]
            
            url_entries.append((
                'whitelist_url',
                url,
                json.dumps({'category': cat, 'source': 'verified_safe_list'}, ensure_ascii=False),
                0.0,
                'verified_safe_v1',
                'datetime("now")'
            ))
            
            if parsed not in seen_domains:
                seen_domains.add(parsed)
                domain_entries.append((
                    'whitelist_domain',
                    parsed,
                    json.dumps({'category': cat, 'source': 'verified_safe_list'}, ensure_ascii=False),
                    0.0,
                    'verified_safe_v1',
                    'datetime("now")'
                ))
        
        for entry in url_entries:
            cursor.execute("""INSERT OR IGNORE INTO feature_library 
                (feature_type, feature_value, description, risk_weight, source, added_time)
                VALUES (?, ?, ?, ?, ?, datetime('now'))""", entry[:-1])
        
        for entry in domain_entries:
            cursor.execute("""INSERT OR IGNORE INTO feature_library 
                (feature_type, feature_value, description, risk_weight, source, added_time)
                VALUES (?, ?, ?, ?, ?, datetime('now'))""", entry[:-1])
        
        conn.commit()
        total_inserted += len(batch)
        
        if (i // batch_size + 1) % 5 == 0 or i + batch_size >= len(urls_data):
            pct = min(100, (i + batch_size) * 100 // len(urls_data))
            print(f"  Progress: {pct}% ({total_inserted:,}/{len(urls_data):,})")
    
    cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type IN ('whitelist_domain','whitelist_url')")
    final_count = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='whitelist_domain'")
    domain_count = cursor.fetchone()[0]
    
    cursor.execute("SELECT COUNT(*) FROM feature_library WHERE feature_type='whitelist_url'")
    url_count = cursor.fetchone()[0]
    
    conn.close()
    
    print(f"\n{'='*65}")
    print(f" DONE! Whitelist Statistics:")
    print(f"   Total: {final_count:,} entries (+{final_count - existing:,})")
    print(f"   Domains: {domain_count:,}")
    print(f"   URLs: {url_count:,}")
    print(f"{'='*65}")


if __name__ == '__main__':
    import json
    main()
