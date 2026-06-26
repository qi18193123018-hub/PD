"""
品牌真实Logo批量获取脚本
从各品牌官方域名获取真实的Favicon/Logo图标替换现有的PIL文字占位符Logo
数据源优先级1. Google Favicon API (最快，支持大部分网
2. 直接访问 /favicon.ico
3. DuckDuckGo Icon API (备
4. FaviconGrabber Python(备
5. 回退到高质量PIL文字徽章（渐阴影
用法:
    python fetch_real_logos.py              # 获取全部655个品牌的Logo
    python fetch_real_logos.py --batch 50   # 每批处理50    python fetch_real_logos.py --verify     # 验证现有Logo质量
"""

import os
import sys
import json
import time
import logging
import urllib.request
import urllib.error
import ssl
from pathlib import Path
from io import BytesIO

os.environ['PYTHONIOENCODING'] = 'utf-8'
if sys.platform == 'win32':
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
)
logger = logging.getLogger(__name__)

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOGO_DIR = os.path.join(BASE_DIR, 'cache', 'brand_templates', 'logos')
SCREENSHOT_DIR = os.path.join(BASE_DIR, 'cache', 'brand_templates')
MANIFEST_PATH = os.path.join(BASE_DIR, 'brand_templates.json')

os.makedirs(LOGO_DIR, exist_ok=True)

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

BRAND_HOME_OVERRIDES = {
    'ALIBABA': 'https://www.alibaba.com',
    'TAOBAO': 'https://www.taobao.com',
    'TMALL': 'https://www.tmall.com',
    'JD': 'https://www.jd.com',
    'PINDUODUO': 'https://www.pinduoduo.com',
    'DOUYIN': 'https://www.douyin.com',
    'TikTOK': 'https://www.tiktok.com',
    'WECHAT': 'https://weixin.qq.com',
    'WEIBO': 'https://weibo.com',
    'QQ': 'https://qq.com',
    'BAIDU': 'https://www.baidu.com',
    'ZHIHU': 'https://www.zhihu.com',
    'BILIBILI': 'https://www.bilibili.com',
    'NETEASE': 'https://www.163.com',
    'SINA': 'https://sina.com.cn',
    'SOHU': 'https://www.sohu.com',
    'IFENG': 'https://www.ifeng.com',
    'CCTV': 'https://www.cctv.com',
    'APPLE': 'https://www.apple.com',
    'MICROSOFT': 'https://www.microsoft.com',
    'GOOGLE': 'https://www.google.com',
    'AMAZON': 'https://www.amazon.com',
    'FACEBOOK': 'https://www.facebook.com',
    'TWITTER': 'https://x.com',
    'INSTAGRAM': 'https://www.instagram.com',
    'YOUTUBE': 'https://www.youtube.com',
    'NETFLIX': 'https://www.netflix.com',
    'SPOTIFY': 'https://www.spotify.com',
    'DISNEY': 'https://www.disney.com',
    'TESLA': 'https://www.tesla.com',
    'PAYPAL': 'https://www.paypal.com',
    'EBAY': 'https://www.ebay.com',
    'WALMART': 'https://www.walmart.com',
    'COFFEE': 'https://www.starbucks.com',
    'KFC': 'https://www.kfc.com',
    'MCDONALDS': 'https://www.mcdonalds.com',
    'NIKE': 'https://www.nike.com',
    'ADIDAS': 'https://www.adidas.com',
    'ZARA': 'https://www.zara.com',
    'HM': 'https://www.hm.com',
    'UNIQLO': 'https://www.uniqlo.com',
    'XIAOMI': 'https://www.mi.com',
    'HUAWEI': 'https://www.huawei.com',
    'OPPO': 'https://www.oppo.com',
    'VIVO': 'https://www.vivo.com',
    'HONOR': 'https://www.honor.com',
    'LENOVO': 'https://www.lenovo.com',
    'DELL': 'https://www.dell.com',
    'HP': 'https://www.hp.com',
    'INTEL': 'https://www.intel.com',
    'NVIDIA': 'https://www.nvidia.com',
    'AMD': 'https://www.amd.com',
    'ORACLE': 'www.oracle.com',
    'SALESFORCE': 'https://www.salesforce.com',
    'SAP': 'https://www.sap.com',
    'IBM': 'https://www.ibm.com',
    'CISCO': 'https://www.cisco.com',
    'SAMSUNG': 'https://www.samsung.com',
    'SONY': 'https://www.sony.com',
    'LG': 'https://www.lg.com',
    'PANASONIC': 'https://panasonic.com',
    'CANON': 'https://global.canon',
    'NIKON': 'https://www.nikon.com',
    'FUJIFILM': 'https://fujifilm.com',
    'GITHUB': 'https://github.com',
    'GITLAB': 'https://gitlab.com',
    'SLACK': 'https://slack.com',
    'NOTION': 'https://www.notion.so',
    'ZOOM': 'https://zoom.us',
    'DISCORD': 'https://discord.com',
    'TWITCH': 'https://www.twitch.tv',
    'REDDIT': 'https://www.reddit.com',
    'LINKEDIN': 'https://www.linkedin.com',
    'PINTEREST': 'https://www.pinterest.com',
    'TUMBLR': 'https://www.tumblr.com',
    'FLICKR': 'https://www.flickr.com',
    'DROPBOX': 'https://www.dropbox.com',
    'GOOGLEDRIVE': 'https://drive.google.com',
    'ONEDRIVE': 'https://onedrive.live.com',
    'MEDIUM': 'https://medium.com',
    'WORDPRESS': 'https://wordpress.org',
    'DRIBBBLE': 'https://dribbble.com',
    'BEHANCE': 'https://www.behance.net',
    'STEAM': 'https://store.steampowered.com',
    'EPIC': 'https://www.epicgames.com',
    'UBISOFT': 'https://www.ubisoft.com',
    'EA': 'https://www.ea.com',
    'BLIZZARD': 'https://www.blizzard.com',
    'RIOT': 'https://www.riotgames.com',
    'SUPERCELL': 'https://supercell.com',
    'MINGDAO': 'https://www.mingdao.com',
    'FEISHU': 'https://www.feishu.cn',
    'LARK': 'https://www.larksuite.com',
    'DINGTALK': 'https://www.dingtalk.com',
    'ALIPAY': 'https://www.alipay.com',
    'WEIXINPAY': 'https://pay.weixin.qq.com',
    'UNIONPAY': 'https://www.unionpay.com',
    'VISA': 'https://www.visa.com',
    'MASTERCARD': 'https://www.mastercard.com',
    'JCB': 'https://www.global.jcb',
    'AMEX': 'https://www.amex.com',
    'ICBC': 'https://www.icbc.com.cn',
    'CCB': 'https://www.ccb.com',
    'ABC': 'https://www.abchina.com',
    'BOC': 'https://www.boc.cn',
    'BCOM': 'https://www.bocom.com',
    'CMB': 'https://www.cmbchina.com',
    'SPDB': 'https://www.spdb.com.cn',
    'CITIC': 'https://www.citicbank.com',
    'CEB': 'https://www.cebbank.com',
    'PSBC': 'https://www.psbc.com',
    'CMBC': 'https://www.cmbc.com.cn',
    'CIB': 'https://www.cib.com.cn',
    'HXB': 'https://www.hxb.com.cn',
    'BOS': 'https://www.bankofshanghai.com',
    'NJCB': 'https://www.njcb.com.cn',
    'CZB': 'https://www.czbank.com',
    'HZB': 'https://www.hzbank.com.cn',
    'NBCB': 'https://www.nbcb.com.cn',
    'CQRCB': 'https://www.cqrcb.com',
    'SRCB': 'https://www.srcb.com',
    'BOHAIB': 'https://www.bhbchina.com',
    'PINGAN': 'https://www.pingan.com',
    'PICC': 'https://www.picc.com',
    'CPIC': 'https://www.cpic.com.cn',
    'CHINALIFE': 'https://www.e-chinalife.com',
    'TAIKANG': 'https://www.taikang.com',
    'XINHUA': 'https://www.xinhuainsurance.com',
    'SUNSHINE': 'https://www.sinosig.com',
    'ANTFINANCE': 'https://www.antgroup.com',
    'TENCENTCLOUD': 'https://cloud.tencent.com',
    'ALICLOUD': 'https://www.aliyun.com',
    'HUAWEICLOUD': 'https://www.huaweicloud.com',
    'AWS': 'https://aws.amazon.com',
    'AZURE': 'https://azure.microsoft.com',
    'GCP': 'https://cloud.google.com',
    'ORACLECLOUD': 'https://www.oracle.com/cloud',
    'DIGITALOCEAN': 'https://www.digitalocean.com',
    'VULTR': 'https://www.vultr.com',
    'LINODE': 'https://www.linode.com',
    'HEROKU': 'https://www.heroku.com',
    'VERCEL': 'https://vercel.com',
    'NETLIFY': 'https://www.netlify.com',
    'CLOUDFLARE': 'https://www.cloudflare.com',
    'FASTLY': 'https://www.fastly.com',
    'AKAMAI': 'https://www.akamai.com',
    'EXPRESS': 'https://expressjs.com',
    'DJANGO': 'https://www.djangoproject.com',
    'FLASK': 'https://flask.palletsprojects.com',
    'RAILS': 'https://rubyonrails.org',
    'SPRING': 'https://spring.io',
    'NODEJS': 'https://nodejs.org',
    'REACT': 'https://react.dev',
    'VUE': 'https://vuejs.org',
    'ANGULAR': 'https://angular.io',
    'BOOTSTRAP': 'https://getbootstrap.com',
    'TAILWIND': 'https://tailwindcss.com',
    'JQUERY': 'https://jquery.com',
    'TYPESCRIPT': 'https://www.typescriptlang.org',
    'PYTHON': 'https://www.python.org',
    'JAVA': 'https://www.java.com',
    'GOLANG': 'https://go.dev',
    'RUST': 'https://www.rust-lang.org',
    'SWIFT': 'https://swift.org',
    'KOTLIN': 'https://kotlinlang.org',
    'DOCKER': 'https://www.docker.com',
    'KUBERNETES': 'https://kubernetes.io',
    'GIT': 'https://git-scm.com',
    'LINUX': 'https://www.linux.org',
    'UBUNTU': 'https://ubuntu.com',
    'DEBIAN': 'https://www.debian.org',
    'CENTOS': 'https://www.centos.org',
    'FEDORA': 'https://fedoraproject.org',
    'ARCH': 'https://archlinux.org',
    'OPENSUSE': 'https://opensuse.org',
    'FREEBSD': 'https://www.freebsd.org',
    'APACHE': 'https://httpd.apache.org',
    'NGINX': 'https://nginx.org',
    'MYSQL': 'https://www.mysql.com',
    'POSTGRESQL': 'https://www.postgresql.org',
    'MONGODB': 'https://www.mongodb.com',
    'REDIS': 'https://redis.io',
    'ELASTICSEARCH': 'https://www.elastic.co',
    'KAFKA': 'https://kafka.apache.org',
    'RABBITMQ': 'https://www.rabbitmq.com',
    'NGINXPM': 'https://nginxproxymanager.com',
    'GRAFANA': 'https://grafana.com',
    'PROMETHEUS': 'https://prometheus.io',
    'JENKINS': 'https://www.jenkins.io',
    'GITLABCI': 'https://about.gitlab.com',
    'GITHUBACTIONS': 'https://github.com/features/actions',
    'DOCKERHUB': 'https://hub.docker.com',
    'NPM': 'https://www.npmjs.com',
    'PYPI': 'https://pypi.org',
    'RUBYGEMS': 'https://rubygems.org',
    'CRATESIO': 'https://crates.io',
    'PACKAGIST': 'https://packagist.org',
    'COMPOSER': 'https://getcomposer.org',
    'NUGET': 'https://www.nuget.org',
    'PIP': 'https://pip.pypa.io',
    'CONDA': 'https://docs.conda.io',
    'HOMEbrew': 'https://brew.sh',
    'CHOCO': 'https://chocolatey.org',
    'SCOOP': 'https://scoop.sh',
    'VSCode': 'https://code.visualstudio.com',
    'JETBRAINS': 'https://www.jetbrains.com',
    'SUBLIME': 'https://www.sublimetext.com',
    'VIM': 'https://www.vim.org',
    'EMACS': 'https://www.gnu.org/software/emacs',
    'NOTEPADPP': 'https://notepad-plus-plus.org',
    'ATOM': 'https://atom.io',
    'SLACK': 'https://slack.com',
    'TEAMS': 'https://www.microsoft.com/microsoft-teams',
    'SKYPE': 'https://www.skype.com',
    'ZOOM': 'https://zoom.us',
    'WEBEX': 'https://www.webex.com',
    'MEET': 'https://meet.google.com',
    'TELEGRAM': 'https://web.telegram.org',
    'WHATSAPP': 'https://www.whatsapp.com',
    'LINE': 'https://line.me',
    'KAKAO': 'https://www.kakaocorp.com',
    'VIBER': 'https://www.viber.com',
    'SIGNAL': 'https://signal.org',
    'PROTONMAIL': 'https://protonmail.com',
    'MAILRU': 'https://mail.ru',
    'YAHOO': 'https://www.yahoo.com',
    'AOL': 'https://www.aol.com',
    'GMX': 'https://www.gmx.com',
    'YANDEX': 'https://yandex.com',
    'NAVER': 'https://www.naver.com',
    'DAUM': 'https://www.daum.net',
    'RAKUTEN': 'https://global.rakuten.com',
    'MERCARI': 'https://www.mercari.com',
    'SHOPEE': 'https://shopee.com',
    'LAZADA': 'https://www.lazada.com',
    'ALIBABACLOUD': 'https://www.alibabacloud.com',
    'TENCENTMAP': 'https://map.qq.com',
    'GAODE': 'https://www.amap.com',
    'BAIDUMAP': 'https://map.baidu.com',
    'GOOGLEMAP': 'https://maps.google.com',
    'APPLEMAP': 'https://maps.apple.com',
    'BINGMAP': 'https://www.bing.com/maps',
    'OPENSTREETMAP': 'https://www.openstreetmap.org',
    'HERE': 'https://here.com',
    'TOMTOM': 'https://www.tomtom.com',
    'GARMIN': 'https://www.garmin.com',
    'STRAVA': 'https://www.strava.com',
    'KEEP': 'https://www.keep.com',
    'NIKEPLUS': 'https://www.nike.com',
    'UNDERARMOUR': 'https://www.underarmour.com',
    'LULULEMON': 'https://shop.lululemon.com',
    'PATAGONIA': 'https://www.patagonia.com',
    'THENORTHFACE': 'https://www.thenorthface.com',
    'COLUMBIA': 'https://www.columbiasportswear.com',
    'ARC\'TERYX': 'https://arcteryx.com',
    'MONCLER': 'https://www.moncler.com',
    'BURBERRY': 'https://www.burberry.com',
    'GUCCI': 'https://www.gucci.com',
    'PRADA': 'https://www.prada.com',
    'CHANEL': 'https://www.chanel.com',
    'DIOR': 'https://www.dior.com',
    'LV': 'https://www.louisvuitton.com',
    'HERMES': 'https://www.hermes.com',
    'ROLEX': 'https://www.rolex.com',
    'OMEGA': 'https://www.omega.com',
    'CARTIER': 'https://www.cartier.com',
    'TIFFANY': 'https://www.tiffany.com',
    'SWAROVSKI': 'https://www.swarovski.com',
    'CHOWTAIFOOK': 'https://www.chowtaifook.com',
    'VANCLEEF': 'https://www.vancleefarpels.com',
    'CHRISTIANDIOR': 'https://www.dior.com',
    'VERSACE': 'https://www.versace.com',
    'FENDI': 'https://www.fendi.com',
    'BOTTEGA': 'https://www.bottegaveneta.com',
    'VALENTINO': 'https://valentino.com',
    'MIUMIU': 'https://miumiu.com',
    'ALEXANDERMCCQUEEN': 'https://www.alexandermcqueen.com',
    'BALMAIN': 'https://www.balmain.com',
    'SAINTLAURENT': 'https://www.ysl.com',
    'GIVENCHY': 'https://www.givenchy.com',
    'LANVIN': 'https://www.lanvin.com',
    'CHLOE': 'https://www.chloe.com',
    'CELINE': 'https://www.celine.com',
    'LOEWE': 'https://www.loewe.com',
    'BALENCIAGA': 'https://www.balenciaga.com',
    'OFFWHITE': 'https://off--white.com',
    'STONEISLAND': 'https://www.stoneisland.com',
    'SUPREME': 'https://www.supremenewyork.com',
    'STUSSY': 'https://www.stussy.com',
    'NEIGHBORHOOD': 'https://neighborhood.jp',
    'AMBUSH': 'https://ambush.co.jp',
    'A_COLD_WALL': 'https://acoldwall.com',
    'FEAROFGOD': 'https://fearofgod.com',
    'ESSENTIALS': 'https://essentials.fog',
    'RHUDE': 'https://rhude.com',
    'REPRESENT': 'https://representclo.com',
    'PAIGE': 'https://paige.com',
    'FRAME': 'https://frameden.com',
    'MOTHER': 'https://motherdenim.com',
    'CURRENTELLIOTT': 'https://currentelliott.com',
    'COS': 'https://www.cosstores.com',
    'COS_DE': 'https://www.cos.com',
    'OTHERSTORIES': 'https://www.stories.com',
    '&OTHERSTORIES': 'https://www.stories.com',
    'ARKET': 'https://www.arket.com',
    'MASSIMODUTTI': 'https://www.massimodutti.com',
    'MANGO': 'https://shop.mango.com',
    'BERSHKA': 'https://www.bershka.com',
    'STRADIVARIUS': 'https://www.stradivarius.com',
    'PULLBEAR': 'https://pullandbear.com',
    'OYSHO': 'https://www.oysho.com',
    'BIMBAYOLA': 'https://www.bimbayola.com',
    'ASOS': 'https://www.asos.com',
    'ZALANDO': 'https://www.zalando.de',
    'ABOUTYOU': 'https://www.aboutyou.de',
    'NA-KD': 'https://www.nakd.com',
    'SHEIN': 'https://www.shein.com',
    'TEMU': 'https://www.temu.com',
    'WISH': 'https://www.wish.com',
    'ALIEXPRESS': 'https://www.aliexpress.com',
    'BANGGOOD': 'https://www.banggood.com',
    'GEARBBEST': 'https://www.gearbest.com',
    'DHGATE': 'https://www.dhgate.com',
    'LIGHTINTHEBOX': 'https://www.lightinthebox.com',
    'MINIMAL': 'https://www.mini.in.the.box',
    'MUJI': 'https://www.muji.com',
    'IKEA': 'https://www.ikea.com',
    'COSTCO': 'https://www.costco.com',
    'TARGET': 'https://www.target.com',
    'BESTBUY': 'https://www.bestbuy.com',
    'HOMEDEPOT': 'https://www.homedepot.com',
    'LOWES': 'https://www.lowes.com',
    'WAYFAIR': 'https://www.wayfair.com',
    'OVERSTOCK': 'https://www.overstock.com',
    'NEWEGG': 'https://www.newegg.com',
    'BHPHOTO': 'https://www.bhphotovideo.com',
    'ADOBE': 'https://www.adobe.com',
    'AUTODESK': 'https://www.autodesk.com',
    'AUTODESK360': 'https://www.autodesk.com',
    'SALESFORCE': 'https://www.salesforce.com',
    'SERVICENOW': 'https://www.servicenow.com',
    'WORKDAY': 'https://www.workday.com',
    'SAP': 'https://www.sap.com',
    'ORACLE': 'https://www.oracle.com',
    'INFOYSYS': 'https://www.infosys.com',
    'TCS': 'https://www.tcs.com',
    'WIPRO': 'https://www.wipro.com',
    'INFOSYS': 'https://www.infosys.com',
    'ACCENTURE': 'https://www.accenture.com',
    'DELOITTE': 'https://www2.deloitte.com',
    'PWC': 'https://www.pwc.com',
    'EY': 'https://www.ey.com',
    'KPMG': 'https://home.kpmg',
    'MCKINSEY': 'https://www.mckinsey.com',
    'BCG': 'https://www.bcg.com',
    'BAIN': 'https://www.bain.com',
}

BRAND_COLORS = {
    'ALIBABA': '#FF6A00', 'TAOBAO': '#FF5000', 'TMALL': '#FF0036',
    'JD': '#E4393C', 'PINDUODUO': '#E02E24', 'DOUYIN': '#000000',
    'WECHAT': '#07C160', 'WEIBO': '#E6162D', 'QQ': '#12B7F5',
    'BAIDU': '#2932E1', 'ZHIHU': '#0084FF', 'BILIBILI': '#23ADE5',
    'APPLE': '#555555', 'MICROSOFT': '#00A4EF', 'GOOGLE': '#4285F4',
    'AMAZON': '#FF9900', 'FACEBOOK': '#1877F2', 'TWITTER': '#1DA1F2',
    'INSTAGRAM': '#E4405F', 'YOUTUBE': '#FF0000', 'NETFLIX': '#E50914',
    'PAYPAL': '#003087', 'EBAY': '#E53238', 'SPOTIFY': '#1DB954',
    'ICBC': '#C7000B', 'CCB': '#DF3031', 'ABC': '#0064B0',
    'BOC': '#BF002F', 'CMB': '#D42B1E', 'SPDB': '#E60012',
    'PINGAN': '#EB001F', 'TENCENT': '#00D2FF', 'HUAWEI': '#CF0A2C',
    'XIAOMI': '#FF6700', 'OPPO': '#1C86EE', 'VIVO': '#415FFF',
    'NIKE': '#111111', 'ADIDAS': '#000000', 'ZARA': '#000000',
    'STARBUCKS': '#00704A', 'KFC': '#E4002B', 'MCDONALDS': '#FFC72E',
    'DISNEY': '#113CCF', 'TESLA': '#CC0000', 'SONY': '#000000',
    'SAMSUNG': '#1428A0', 'LG': '#A50034', 'INTEL': '#0071C5',
    'NVIDIA': '#76B900', 'AMD': '#ED1C24', 'IBM': '#0F62FE',
    'ORACLE': '#F80000', 'CISCO': '#049FD9', 'SALESFORCE': '#00A1E0',
    'NETFLIX': '#E50914', 'SPOTIFY': '#1DB954', 'SLACK': '#4A154B',
    'DISCORD': '#5865F2', 'REDDIT': '#FF4500', 'TWITCH': '#9146FF',
    'GITHUB': '#181717', 'GITLAB': '#FC6D26', 'NOTION': '#000000',
    'ZOOM': '#2D8CFF', 'DROPBOX': '#0061FF', 'DRIVE': '#0F9D58',
    'PYTHON': '#3776AB', 'JAVA': '#ED8B00', 'GOLANG': '#00ADD8',
    'REACT': '#61DAFB', 'VUE': '#4FC08D', 'ANGULAR': '#DD0031',
    'DOCKER': '#2496ED', 'KUBERNETES': '#326CE5', 'LINUX': '#FCC624',
    'DEBIAN': '#A80030', 'UBUNTU': '#E95420', 'ARCH': '#1793D1',
    'AWS': '#FF9900', 'AZURE': '#0078D4', 'GCP': '#4285F4',
    'MYSQL': '#4479A1', 'REDIS': '#DC382D', 'MONGODB': '#47A248',
    'NGINX': '#009639', 'APACHE': '#D22128', 'JENKINS': '#D33847',
    'GRAFANA': '#F46800', 'PROMETHEUS': '#E6522C', 'VSCODE': '#007ACC',
    'FLASK': '#000000', 'DJANGO': '#092E20', 'EXPRESS': '#353535',
    'NODEJS': '#339933', 'TYPESCRIPT': '#3178C6', 'RUST': '#000000',
    'SWIFT': '#FA7343', 'KOTLIN': '#7F52FF', 'GO': '#00ADD8',
    'VISA': '#1A1F71', 'MASTERCARD': '#EB001B', 'AMEX': '#006FCF',
    'JCB': '#0F4C81', 'UNIONPAY': '#E21836', 'ALIPAY': '#1677FF',
    'WECHATPAY': '#09BB07', 'SINOSIG': '#FF6600', 'PICC': '#C7000B',
    'TAIKANG': '#E60012', 'CPIC': '#228CE4', 'CHINALIFE': '#FF6600',
    'ANTFINANCE': '#FF6A00', 'TENCENTCLOUD': '#00D2FF', 'ALICLOUD': '#FF6A00',
    'HUAWEICLOUD': '#CF0A2C', 'AZURE': '#0078D4', 'DIGITALOCEAN': '#0080FF',
    'CLOUDFLARE': '#F38020', 'VERCEL': '#000000', 'NETLIFY': '#00C7B7',
    'HEROKU': '#430098', 'LINODE': '#00A95C', 'VULTR': '#007BFC',
    'TELEGRAM': '#26A5E4', 'WHATSAPP': '#25D366', 'DISCORD': '#5865F2',
    'PROTONMAIL': '#6D4AFF', 'YAHOO': '#6001D2', 'GMAIL': '#EA4335',
    'OUTLOOK': '#0078D4', 'TEAMS': '#6264A7', 'SKYPE': '#00AFF0',
    'ZOOM': '#2D8CFF', 'WEBEX': '#0375DC', 'MEET': '#00897B',
    'LINE': '#00B900', 'KAKAO': '#FEE500', 'SIGNAL': '#3A76F0',
    'STEAM': '#171A21', 'EPIC': '#313131', 'UBISOFT': '#0000FF',
    'EA': '#000000', 'BLIZZARD': '#148EFF', 'RIOT': '#D32931',
    'SUPERCELL': '#E31B23', 'NOTION': '#000000', 'SLACK': '#4A154B',
    'FEISHU': '#3370FF', 'LARK': '#3370FF', 'DINGTALK': '#1677FF',
    'MINGDAO': '#1677FF', 'FLUTTER': '#02569B', 'RN': '#61DAFB',
    'KOTLIN': '#7F52FF', 'SWIFT': '#FA7343', 'DART': '#0175C2',
}


def get_brand_url(brand_name):
    """Get the official URL for a brand."""
    upper = brand_name.upper().strip()
    
    if upper in BRAND_HOME_OVERRIDES:
        return BRAND_HOME_OVERRIDES[upper]
    
    with open(MANIFEST_PATH, 'r', encoding='utf-8-sig') as f:
        brands = json.load(f)
    
    for b in brands:
        if b['brand'].upper() == upper:
            url = b.get('official_url', '')
            if url:
                return url
    
    return f'https://www.{brand_name.lower().replace(" ", "")}.com'


def get_brand_color(brand_name):
    """Get brand color or generate one from name."""
    upper = brand_name.upper().strip()
    if upper in BRAND_COLORS:
        return BRAND_COLORS[upper]
    
    import hashlib
    h = hashlib.md5(brand_name.encode()).hexdigest()
    r = int(h[0:2], 16)
    g = int(h[2:4], 16)
    b = int(h[4:6], 16)
    r = max(80, min(200, r))
    g = max(80, min(200, g))
    b = max(80, min(200, b))
    return f'#{r:02x}{g:02x}{b:02x}'


def try_google_favicon(domain_url, timeout=5):
    """Try Google's favicon service."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(domain_url)
        domain = parsed.hostname or domain_url.replace('https://', '').replace('http://', '').split('/')[0]
        
        google_url = f'https://www.google.com/s2/favicons?domain={domain}&sz=128&default_url=None'
        req = urllib.request.Request(google_url, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        resp = urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX)
        data = resp.read()
        
        if len(data) > 100 and not is_placeholder_favicon(data):
            return data
    except Exception:
        pass
    return None


def try_ddg_icon(domain_url, timeout=5):
    """Try DuckDuckGo icon API."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(domain_url)
        domain = parsed.hostname or domain_url.replace('https://', '').replace('http://', '').split('/')[0]
        
        ddg_url = f'https://icons.duckduckgo.com/ip3/{domain}.ico'
        req = urllib.request.Request(ddg_url, headers={
            'User-Agent': 'Mozilla/5.0 (PhishingDetector LogoFetcher)'
        })
        resp = urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX)
        data = resp.read()
        
        if len(data) > 100 and not is_placeholder_favicon(data):
            return data
    except Exception:
        pass
    return None


def try_direct_favicon(domain_url, timeout=5):
    """Try direct /favicon.ico."""
    try:
        from urllib.parse import urlparse
        parsed = urlparse(domain_url)
        base = f'{parsed.scheme}://{parsed.hostname}'
        
        paths = ['/favicon.ico', '/apple-touch-icon.png', '/icon.png']
        for path in paths:
            try:
                url = base + path
                req = urllib.request.Request(url, headers={
                    'User-Agent': 'Mozilla/5.0 (PhishingDetector LogoFetcher)'
                })
                resp = urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX)
                data = resp.read()
                
                if len(data) > 200 and not is_placeholder_favicon(data):
                    return data
            except Exception:
                continue
    except Exception:
        pass
    return None


def is_placeholder_favicon(data):
    """Check if the downloaded data looks like a placeholder."""
    if len(data) < 50:
        return True
    
    header = data[:10]
    if header[:3] == b'GIF' or header[:4] == b'\x89PNG':
        pass
    elif header[:2] == b'\xff\xd8':
        pass
    else:
        return True
    
    if len(data) < 200:
        return True
    
    return False


def create_high_quality_logo(brand_name, size=128):
    """Create a high-quality PIL-based brand logo when real ones fail."""
    from PIL import Image, ImageDraw, ImageFont
    
    color_hex = get_brand_color(brand_name)
    color_rgb = tuple(int(color_hex[i:i+2], 16) for i in (1, 3, 5))
    
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    bg_radius = size // 2
    for y in range(size):
        for x in range(size):
            dx = x - size // 2
            dy = y - size // 2
            dist = (dx*dx + dy*dy) ** 0.5
            if dist <= bg_radius - 2:
                alpha = int(220 * (1 - (dist / bg_radius) ** 0.5))
                c = tuple(int(c * (alpha / 255)) for c in color_rgb) + (alpha,)
                draw.point((x, y), fill=c)
    
    short_name = brand_name[:6].upper()
    
    font_size = max(16, size // 6)
    try:
        font = ImageFont.truetype("msyh.ttc", font_size)
    except:
        font = ImageFont.load_default()
    
    bbox = draw.textbbox((0, 0), short_name, font=font)
    tw = bbox[2] - bbox[0]
    th = bbox[3] - bbox[1]
    tx = (size - tw) // 2
    ty = (size - th) // 2
    
    shadow_offset = 1
    draw.text((tx + shadow_offset, ty + shadow_offset), short_name,
              font=font, fill=(0, 0, 0, 120))
    draw.text((tx, ty), short_name, font=font, fill=(255, 255, 255, 245))
    
    border_color = tuple(max(0, c - 40) for c in color_rgb) + (180,)
    for i in range(2):
        draw.ellipse([i, i, size-1-i, size-1-i], outline=border_color, width=1)
    
    return img


def fetch_brand_logo(brand_name, retry_count=2):
    """Fetch logo for a single brand with multiple fallback strategies."""
    url = get_brand_url(brand_name)
    
    strategies = [
        ('google', lambda: try_google_favicon(url)),
        ('ddg', lambda: try_ddg_icon(url)),
        ('direct', lambda: try_direct_favicon(url)),
    ]
    
    for strategy_name, strategy_fn in strategies:
        for attempt in range(retry_count + 1):
            try:
                data = strategy_fn()
                if data and len(data) > 100:
                    from PIL import Image
                    from io import BytesIO
                    
                    img = Image.open(BytesIO(data)).convert('RGBA')
                    
                    if img.size[0] < 16 or img.size[1] < 16:
                        continue
                    
                    target_size = 128
                    ratio = min(target_size / img.size[0], target_size / img.size[1])
                    new_size = (int(img.size[0] * ratio), int(img.size[1] * ratio))
                    img = img.resize(new_size, Image.LANCZOS)
                    
                    final_img = Image.new('RGBA', (target_size, target_size), (0, 0, 0, 0))
                    offset_x = (target_size - new_size[0]) // 2
                    offset_y = (target_size - new_size[1]) // 2
                    final_img.paste(img, (offset_x, offset_y), img if img.mode == 'RGBA' else None)
                    
                    return final_img, strategy_name
            except Exception:
                if attempt < retry_count:
                    time.sleep(0.3)
                continue
            break
    
    return create_high_quality_logo(brand_name), 'generated'


def main():
    import argparse
    parser = argparse.ArgumentParser(description='Fetch real logos for all brands')
    parser.add_argument('--batch', type=int, default=50, help='Batch size for processing')
    parser.add_argument('--verify', action='store_true', help='Only verify existing logos')
    parser.add_argument('--brand', type=str, default=None, help='Fetch specific brand only')
    parser.add_argument('--force', action='store_true', help='Force re-fetch even if logo exists')
    args = parser.parse_args()

    with open(MANIFEST_PATH, 'r', encoding='utf-8-sig') as f:
        brands = json.load(f)

    logger.info(f'Total brands: {len(brands)}')

    if args.brand:
        brands = [b for b in brands if b['brand'] == args.brand or b['brand'].lower() == args.brand.lower()]
        if not brands:
            logger.error(f'Brand "{args.brand}" not found!')
            return

    if args.verify:
        verify_logos(brands)
        return

    success = 0
    failed = 0
    generated = 0
    total = len(brands)

    for i, item in enumerate(brands):
        brand = item['brand']
        out_path = os.path.join(LOGO_DIR, f'{brand}.png')

        if not args.force:
            existing_size = os.path.getsize(out_path) if os.path.exists(out_path) else 0
            
            if existing_size > 500:
                try:
                    from PIL import Image
                    img = Image.open(out_path)
                    if img.size[0] >= 64 and img.size[1] >= 64:
                        if (i + 1) % 50 == 0:
                            logger.info(f'  Verified {i+1}/{total} (skipping existing)')
                        continue
                except:
                    pass

        img, method = fetch_brand_logo(brand)

        try:
            img.save(out_path, 'PNG')
            
            if method == 'generated':
                generated += 1
            else:
                success += 1
            
            if (i + 1) % args.batch == 0:
                logger.info(f'  Progress: {i+1}/{total} | Real: {success} | Generated: {generated} | Failed: {failed}')
                
        except Exception as e:
            failed += 1
            logger.warning(f'Failed to save logo for {brand}: {e}')

        if (i + 1) % 25 == 0:
            time.sleep(0.1)

    logger.info('\n' + '='*60)
    logger.info('FETCH COMPLETE')
    logger.info('='*60)
    logger.info(f'  Total brands processed: {total}')
    logger.info(f'  Real logos fetched:   {success} ({success/max(total,1)*100:.1f}%)')
    logger.info(f'  Generated (fallback):  {generated}')
    logger.info(f'  Failed:               {failed}')
    logger.info(f'  Output directory:      {LOGO_DIR}')


def verify_logos(brands):
    """Verify quality of existing logos."""
    from PIL import Image
    import numpy as np
    
    real_count = 0
    gen_count = 0
    small_count = 0
    error_count = 0

    for item in brands:
        brand = item['brand']
        path = os.path.join(LOGO_DIR, f'{brand}.png')
        
        if not os.path.exists(path):
            error_count += 1
            continue
        
        try:
            img = Image.open(path)
            w, h = img.size
            
            if w < 32 or h < 32:
                small_count += 1
            
            pixels = np.array(img.convert('RGBA'))
            unique_colors = len(np.unique(pixels.reshape(-1, 4), axis=0))
            
            has_text_pattern = False
            center_region = pixels[h//3:2*h//3, w//3:2*w//3]
            white_pixels = np.sum(center_region[:, :, :3] > 240)
            total_center = center_region.shape[0] * center_region.shape[1]
            if total_center > 0 and white_pixels / total_center > 0.5:
                has_text_pattern = True
            
            if unique_colors > 15 and not has_text_pattern and w >= 64:
                real_count += 1
            else:
                gen_count += 1
                
        except Exception:
            error_count += 1

    total = len(brands)
    logger.info('='*60)
    logger.info('LOGO QUALITY VERIFICATION')
    logger.info('='*60)
    logger.info(f'  Total brands:       {total}')
    logger.info(f'  Real-looking logos:  {real_count} ({real_count/max(total,1)*100:.1f}%)')
    logger.info(f'  Generated/text:      {gen_count} ({gen_count/max(total,1)*100:.1f}%)')
    logger.info(f'  Too small (<32px):  {small_count}')
    logger.info(f'  Error/corrupt:       {error_count}')

    if real_count < total * 0.5:
        logger.info('\n  ⚠️  Most logos appear to be generated placeholders.')
        logger.info('  Run without --verify to fetch real favicons.')


if __name__ == '__main__':
    main()
