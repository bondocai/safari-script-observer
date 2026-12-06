// The most-phished brands and the registrable domains they sign people in on.
// A sign-in page that names one of these brands in its title, on a domain not
// listed for it, is a fact code can check, whatever model (or none) is in use.
// Names are matched as whole words in the page title, case ignored.
// Keep entries to brands whose sign-in happens on their own domains; a brand
// that hosts sign-in for others (an identity provider) lists those hosts too.

const phishedBrands = [
  {brand: "Microsoft", names: ["microsoft", "outlook.com", "office 365", "microsoft 365", "onedrive", "hotmail", "xbox", "microsoft teams"],
   domains: ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "office365.com", "outlook.com", "sharepoint.com",
             "onedrive.com", "xbox.com", "azure.com", "msn.com", "skype.com", "bing.com", "windows.com", "microsoft365.com", "cloud.microsoft"]},
  {brand: "Google", names: ["google", "gmail", "google drive", "google docs", "youtube"],
   domains: ["google.com", "gmail.com", "youtube.com", "googleusercontent.com", "withgoogle.com"]},
  {brand: "Apple", names: ["icloud", "apple id", "apple account", "itunes", "apple store", "find my iphone"],
   domains: ["apple.com", "icloud.com", "itunes.com"]},
  {brand: "Amazon", names: ["amazon", "amazon prime", "prime video", "aws"],
   domains: ["amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.co.jp",
             "amazon.com.au", "amazon.in", "amazon.com.mx", "amazon.com.br", "amazon.nl", "amazon.se", "amazon.pl", "amazon.sg",
             "amazon.ae", "amazon.sa", "amazon.com.tr", "amazon.eg", "amazon.com.be", "primevideo.com", "amazonaws.com", "aws.amazon.com", "awsapps.com"]},
  {brand: "PayPal", names: ["paypal"], domains: ["paypal.com", "paypal.me"]},
  {brand: "Venmo", names: ["venmo"], domains: ["venmo.com"]},
  {brand: "Cash App", names: ["cash app", "cashapp"], domains: ["cash.app", "squareup.com", "block.xyz"]},
  {brand: "Zelle", names: ["zelle"], domains: ["zellepay.com"]},
  {brand: "Netflix", names: ["netflix"], domains: ["netflix.com"]},
  {brand: "Spotify", names: ["spotify"], domains: ["spotify.com"]},
  {brand: "Disney+", names: ["disney+", "disney plus"], domains: ["disneyplus.com", "disney.com", "go.com"]},
  {brand: "Hulu", names: ["hulu"], domains: ["hulu.com"]},
  {brand: "Facebook", names: ["facebook"], domains: ["facebook.com", "meta.com", "fb.com", "messenger.com"]},
  {brand: "Instagram", names: ["instagram"], domains: ["instagram.com", "facebook.com", "meta.com"]},
  {brand: "WhatsApp", names: ["whatsapp"], domains: ["whatsapp.com", "whatsapp.net", "facebook.com"]},
  {brand: "LinkedIn", names: ["linkedin"], domains: ["linkedin.com"]},
  {brand: "X (Twitter)", names: ["twitter"], domains: ["twitter.com", "x.com"]},
  {brand: "TikTok", names: ["tiktok"], domains: ["tiktok.com"]},
  {brand: "Snapchat", names: ["snapchat"], domains: ["snapchat.com"]},
  {brand: "Discord", names: ["discord"], domains: ["discord.com", "discord.gg", "discordapp.com"]},
  {brand: "Telegram", names: ["telegram"], domains: ["telegram.org", "t.me"]},
  {brand: "Steam", names: ["steam community", "steamcommunity", "steampowered"], domains: ["steampowered.com", "steamcommunity.com"]},
  {brand: "Roblox", names: ["roblox"], domains: ["roblox.com"]},
  {brand: "Epic Games", names: ["epic games", "fortnite"], domains: ["epicgames.com"]},
  {brand: "PlayStation", names: ["playstation", "psn"], domains: ["playstation.com", "sony.com", "sonyentertainmentnetwork.com"]},
  {brand: "Nintendo", names: ["nintendo"], domains: ["nintendo.com", "nintendo.net"]},
  {brand: "Dropbox", names: ["dropbox"], domains: ["dropbox.com"]},
  {brand: "Box", names: ["box.com"], domains: ["box.com"]},
  {brand: "DocuSign", names: ["docusign"], domains: ["docusign.com", "docusign.net"]},
  {brand: "Adobe", names: ["adobe", "adobe sign", "acrobat"], domains: ["adobe.com", "adobelogin.com", "adobesign.com", "echosign.com"]},
  {brand: "Zoom", names: ["zoom.us", "zoom workplace", "zoom meetings"], domains: ["zoom.us", "zoom.com", "zoomgov.com"]},
  {brand: "Slack", names: ["slack"], domains: ["slack.com"]},
  {brand: "GitHub", names: ["github"], domains: ["github.com"]},
  {brand: "GitLab", names: ["gitlab"], domains: ["gitlab.com"]},
  {brand: "Atlassian", names: ["atlassian", "jira", "confluence", "trello", "bitbucket"],
   domains: ["atlassian.com", "atlassian.net", "trello.com", "bitbucket.org"]},
  {brand: "Salesforce", names: ["salesforce"], domains: ["salesforce.com", "force.com", "my.salesforce.com"]},
  {brand: "Okta", names: ["okta"], domains: ["okta.com", "oktapreview.com", "okta-emea.com"]},
  {brand: "Yahoo", names: ["yahoo", "yahoo mail"], domains: ["yahoo.com", "yahoo.co.jp", "aol.com"]},
  {brand: "AOL", names: ["aol"], domains: ["aol.com", "yahoo.com"]},
  {brand: "Proton", names: ["proton mail", "protonmail"], domains: ["proton.me", "protonmail.com"]},
  {brand: "Coinbase", names: ["coinbase"], domains: ["coinbase.com"]},
  {brand: "Binance", names: ["binance"], domains: ["binance.com", "binance.us"]},
  {brand: "Kraken", names: ["kraken"], domains: ["kraken.com"]},
  {brand: "Crypto.com", names: ["crypto.com"], domains: ["crypto.com"]},
  {brand: "Gemini", names: ["gemini exchange"], domains: ["gemini.com"]},
  {brand: "MetaMask", names: ["metamask"], domains: ["metamask.io"]},
  {brand: "Ledger", names: ["ledger live", "ledger wallet"], domains: ["ledger.com"]},
  {brand: "Trezor", names: ["trezor"], domains: ["trezor.io"]},
  {brand: "Phantom", names: ["phantom wallet"], domains: ["phantom.app", "phantom.com"]},
  {brand: "OpenSea", names: ["opensea"], domains: ["opensea.io"]},
  {brand: "Chase", names: ["chase bank", "chase online", "jpmorgan chase"], domains: ["chase.com", "jpmorgan.com", "jpmorganchase.com"]},
  {brand: "Bank of America", names: ["bank of america", "bofa"], domains: ["bankofamerica.com", "bofa.com", "ml.com", "merrilledge.com"]},
  {brand: "Wells Fargo", names: ["wells fargo"], domains: ["wellsfargo.com", "wf.com"]},
  {brand: "Citi", names: ["citibank", "citi online"], domains: ["citi.com", "citibank.com", "citigroup.com"]},
  {brand: "Capital One", names: ["capital one"], domains: ["capitalone.com"]},
  {brand: "U.S. Bank", names: ["u.s. bank", "us bank"], domains: ["usbank.com"]},
  {brand: "PNC", names: ["pnc bank"], domains: ["pnc.com"]},
  {brand: "Truist", names: ["truist"], domains: ["truist.com"]},
  {brand: "TD Bank", names: ["td bank"], domains: ["td.com", "tdbank.com"]},
  {brand: "American Express", names: ["american express", "amex"], domains: ["americanexpress.com", "aexp.com"]},
  {brand: "Discover", names: ["discover card"], domains: ["discover.com"]},
  {brand: "Navy Federal", names: ["navy federal"], domains: ["navyfederal.org"]},
  {brand: "USAA", names: ["usaa"], domains: ["usaa.com"]},
  {brand: "Charles Schwab", names: ["schwab", "charles schwab"], domains: ["schwab.com", "schwabplan.com", "schwab.net", "tdameritrade.com"]},
  {brand: "Fidelity", names: ["fidelity investments", "netbenefits"], domains: ["fidelity.com", "fmr.com", "fidelityinvestments.com"]},
  {brand: "Vanguard", names: ["vanguard investments", "vanguard.com"], domains: ["vanguard.com"]},
  {brand: "Robinhood", names: ["robinhood"], domains: ["robinhood.com"]},
  {brand: "E*TRADE", names: ["e*trade", "etrade"], domains: ["etrade.com", "morganstanley.com"]},
  {brand: "HSBC", names: ["hsbc"], domains: ["hsbc.com", "hsbc.co.uk", "us.hsbc.com", "hsbc.com.hk"]},
  {brand: "Barclays", names: ["barclays"], domains: ["barclays.co.uk", "barclays.com", "barclaycardus.com", "barclaycard.co.uk"]},
  {brand: "Lloyds", names: ["lloyds bank"], domains: ["lloydsbank.com", "lloydsbank.co.uk"]},
  {brand: "Santander", names: ["santander"], domains: ["santander.co.uk", "santanderbank.com", "santander.com"]},
  {brand: "Revolut", names: ["revolut"], domains: ["revolut.com"]},
  {brand: "Wise", names: ["wise transfer", "transferwise"], domains: ["wise.com", "transferwise.com"]},
  {brand: "Stripe", names: ["stripe"], domains: ["stripe.com"]},
  {brand: "Square", names: ["squareup"], domains: ["squareup.com", "square.site", "square.com"]},
  {brand: "Shopify", names: ["shopify"], domains: ["shopify.com", "myshopify.com"]},
  {brand: "eBay", names: ["ebay"], domains: ["ebay.com", "ebay.co.uk", "ebay.de", "ebay.ca", "ebay.com.au", "ebay.fr", "ebay.it"]},
  {brand: "Etsy", names: ["etsy"], domains: ["etsy.com"]},
  {brand: "Walmart", names: ["walmart"], domains: ["walmart.com", "walmart.ca"]},
  {brand: "Target", names: ["target.com"], domains: ["target.com"]},
  {brand: "Costco", names: ["costco"], domains: ["costco.com", "costco.ca"]},
  {brand: "Best Buy", names: ["best buy"], domains: ["bestbuy.com", "bestbuy.ca"]},
  {brand: "Home Depot", names: ["home depot"], domains: ["homedepot.com"]},
  {brand: "Booking.com", names: ["booking.com"], domains: ["booking.com"]},
  {brand: "Airbnb", names: ["airbnb"], domains: ["airbnb.com", "airbnb.co.uk", "airbnb.ca"]},
  {brand: "Expedia", names: ["expedia"], domains: ["expedia.com"]},
  {brand: "Uber", names: ["uber"], domains: ["uber.com"]},
  {brand: "DoorDash", names: ["doordash"], domains: ["doordash.com"]},
  {brand: "USPS", names: ["usps", "postal service"], domains: ["usps.com"]},
  {brand: "UPS", names: ["ups.com", "ups my choice"], domains: ["ups.com"]},
  {brand: "FedEx", names: ["fedex"], domains: ["fedex.com"]},
  {brand: "DHL", names: ["dhl express", "dhl"], domains: ["dhl.com", "dhl.de"]},
  {brand: "Royal Mail", names: ["royal mail"], domains: ["royalmail.com"]},
  {brand: "IRS", names: ["irs.gov", "internal revenue service"], domains: ["irs.gov"]},
  {brand: "HMRC", names: ["hmrc"], domains: ["gov.uk"]},
  {brand: "Social Security", names: ["social security administration"], domains: ["ssa.gov"]},
  {brand: "E-ZPass", names: ["e-zpass", "ezpass"], domains: ["e-zpassny.com", "ezpassnj.com", "ezpassva.com", "ezpassmd.com", "e-zpassiag.com", "ezpassde.com", "paturnpike.com", "ezpassmaine.com", "ezpassnh.com", "ezdrivema.com", "ezpassoh.com", "ezpassil.com", "getipass.com", "e-zpassri.com"]},
  {brand: "SunPass", names: ["sunpass"], domains: ["sunpass.com"]},
  {brand: "FasTrak", names: ["fastrak"], domains: ["bayareafastrak.org", "thetollroads.com"]},
  {brand: "AT&T", names: ["at&t"], domains: ["att.com", "att.net", "currently.com"]},
  {brand: "Verizon", names: ["verizon"], domains: ["verizon.com", "verizonwireless.com"]},
  {brand: "T-Mobile", names: ["t-mobile"], domains: ["t-mobile.com"]},
  {brand: "Comcast Xfinity", names: ["xfinity", "comcast"], domains: ["xfinity.com", "comcast.com", "comcast.net"]},
  {brand: "Spectrum", names: ["spectrum.net"], domains: ["spectrum.com", "spectrum.net", "charter.com"]},
  {brand: "Norton", names: ["norton 360", "norton lifelock", "lifelock"], domains: ["norton.com", "nortonlifelock.com", "gen.com"]},
  {brand: "McAfee", names: ["mcafee"], domains: ["mcafee.com"]},
  {brand: "Geek Squad", names: ["geek squad"], domains: ["bestbuy.com", "geeksquad.com"]},
  {brand: "OpenAI", names: ["chatgpt", "openai"], domains: ["openai.com", "chatgpt.com"]},
  {brand: "Anthropic", names: ["claude.ai", "anthropic"], domains: ["anthropic.com", "claude.ai", "claude.com"]}
];

const brandNamePatterns = phishedBrands.map(entry => ({entry,
  pattern: new RegExp("(^|[^a-z0-9])(" + entry.names.map(n => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|") + ")($|[^a-z0-9])", "i")}));

// The listed brand a sign-in page's title claims, if any (first match wins).
function listedBrandIn(title) {
  const text = String(title || "");
  if (!/sign[\s-]?in|log[\s-]?in|login|log on|verify|verification|password/i.test(text)) return null;
  return brandNamePatterns.find(({pattern}) => pattern.test(text))?.entry || null;
}

// Whether a host belongs to one of the brand's domains.
function brandOwns(entry, host) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "");
  return entry.domains.some(d => h === d || h.endsWith("." + d));
}

// Sign-in providers' device-code pages, and who owns them.
const deviceLoginOwners = {
  "microsoft": ["microsoft.com", "microsoftonline.com", "live.com", "office.com", "azure.com", "vscode.dev", "github.dev", "visualstudio.com"],
  "github": ["github.com", "github.dev", "vscode.dev"],
  "google": ["google.com"],
  "aws": ["amazonaws.com", "aws.amazon.com", "awsapps.com"]
};
function deviceLoginProvider(target) {
  const t = String(target || "").toLowerCase();
  return /microsoft|aka\.ms/.test(t) ? "microsoft" : t.includes("github") ? "github" : t.includes("google") ? "google" : t.includes("amazonaws") ? "aws" : null;
}
