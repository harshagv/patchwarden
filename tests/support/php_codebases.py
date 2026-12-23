"""Small synthetic codebases in the shape of well-known PHP projects, for the migration tests.

All code here was written for these tests: only the folder layouts and naming habits follow the real
projects (WordPress, Bedrock, Laravel, Symfony, Drupal, Joomla, Magento, CodeIgniter).

A line that really breaks (or is newly deprecated) between `from_version` and PHP 8.4 carries a
`BREAK:<rule id>` marker in a comment. The markers are the expected result: every other line is fine on
PHP 8.4, so any hit there is a false alarm. The scanner masks comments, so a marker never affects a hit.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TO_VERSION = "8.4.27"
_MARK = re.compile(r"BREAK:([a-z0-9_]+(?:,[a-z0-9_]+)*)")


@dataclass(frozen=True)
class Codebase:
    name: str
    from_version: str
    files: dict[str, str]
    # files of the project's own core that the product documents it skips (docs/TECHNICAL.md, Phase 4)
    core: frozenset[str] = field(default_factory=frozenset)

    @property
    def expected(self) -> set[tuple[str, int, str]]:
        """(file, line, rule) for every marked line."""
        return {(path, n, rule)
                for path, text in self.files.items()
                for n, line in enumerate(text.split("\n"), start=1)
                for m in _MARK.finditer(line)
                for rule in m.group(1).split(",")}


PLAIN = Codebase("plain", "5.6.40", {
    "index.php": """<?php
require 'lib/db.inc';
$page = isset($_GET['page']) ? $_GET['page'] : 'home';
?>
<html>
<body>
<p>Don't worry: each (visitor) can split the bill.</p>
<?php if ($page == 'home') { ?>
  <h1><?= htmlspecialchars($page) ?></h1>
<?php } // end of the page ?>
<p>It's done, call mysql_query("later")</p>
<?php
$rows = db_rows('SELECT * FROM guests');
while (list($k, $row) = each($rows)) { // BREAK:each
    echo $row['name'], "\\n";
}
?>
</body>
</html>
""",
    "lib/db.inc": """<?php
$link = mysql_connect('localhost', 'demo', ''); // BREAK:mysql_ext
function db_rows($sql) {
    global $link;
    $res = mysql_query($sql, $link); // BREAK:mysql_ext
    $out = array();
    while ($row = mysql_fetch_assoc($res)) { // BREAK:mysql_ext
        $out[] = $row;
    }
    return $out;
}
""",
    "lib/text.php": """<?php
/* Old helpers: ereg() and split() used to live here. */
function first_letter($s) {
    return $s{0}; // BREAK:curly_offset
}
function words($s) {
    return split(' ', $s); // BREAK:ereg
}
function clean($s) {
    if (get_magic_quotes_gpc()) { // BREAK:magic_quotes
        $s = stripslashes($s);
    }
    return $s;
}
""",
})

_WP_PLUGIN = """<?php
/**
 * Plugin Name: Tiny Orders
 */
class Tiny_Orders {
    public $items = array();

    public function total( $discount = 0 ) {
        $sum = 0;
        foreach ( $this->items as $item ) {
            $sum += $item['price'];
        }
        return $sum - $discount;
    }

    public function label( WP_Post $post = null ) { // BREAK:implicit_nullable
        return "Order ${label}"; // BREAK:dollar_brace_interp
    }
}
add_action( 'init', create_function( '', 'tiny_orders_init();' ) ); // BREAK:create_function
"""

_WP_THEME = """<?php
function tiny_theme_code( $sku ) {
    return $sku{0} . '-' . $sku{1}; // BREAK:curly_offset
}
?>
<script>
var price = "${price}"; if (a) { each(b); }
</script>
<?php
echo strftime( '%Y' ); // BREAK:deprecated_81
"""

_WP_CORE_FILE = """<?php
function wp_old_core_helper( $a ) {
    return each( $a );
}
"""

WORDPRESS = Codebase("wordpress", "7.4.33", {
    "index.php": "<?php\ndefine( 'WP_USE_THEMES', true );\nrequire __DIR__ . '/wp-blog-header.php';\n",
    "wp-blog-header.php": "<?php\n",
    "wp-config.php": "<?php\ndefine( 'DB_NAME', 'demo' );\n$table_prefix = 'wp_';\n",
    "wp-includes/functions.php": _WP_CORE_FILE,
    "wp-admin/admin.php": _WP_CORE_FILE,
    "wp-content/plugins/tiny-orders/tiny-orders.php": _WP_PLUGIN,
    "wp-content/mu-plugins/loader.php": "<?php\necho money_format( '%i', 3 ); // BREAK:money_format\n",
    "wp-content/themes/tiny/functions.php": _WP_THEME,
}, core=frozenset({"wp-includes/functions.php", "wp-admin/admin.php"}))

# Bedrock (roots.io) keeps WordPress core in web/wp and the site's own code in web/app.
BEDROCK = Codebase("bedrock", "7.4.33", {
    "config/application.php": "<?php\ndefine('WP_ENV', getenv('WP_ENV') ?: 'production');\n",
    "web/index.php": "<?php\nrequire __DIR__ . '/wp/wp-blog-header.php';\n",
    "web/wp-config.php": "<?php\nrequire_once dirname(__DIR__) . '/config/application.php';\n",
    "web/wp/wp-includes/functions.php": _WP_CORE_FILE,
    "web/wp/wp-admin/admin.php": _WP_CORE_FILE,
    "web/app/plugins/tiny-orders/tiny-orders.php": _WP_PLUGIN,
    "web/app/themes/tiny/functions.php": _WP_THEME,
}, core=frozenset({"web/wp/wp-includes/functions.php", "web/wp/wp-admin/admin.php"}))

LARAVEL = Codebase("laravel", "7.4.33", {
    "public/index.php": "<?php\n\nuse App\\Kernel;\n\nrequire __DIR__.'/../vendor/autoload.php';\n(new Kernel)->run();\n",
    "app/Support/Items.php": """<?php

namespace App\\Support;

class Items
{
    protected array $items;

    public function __construct(array $items)
    {
        $this->items = $items;
    }

    public function each(callable $callback): self
    {
        foreach ($this->items as $key => $item) {
            $callback($item, $key);
        }

        return $this;
    }

    public function split(int $size): array
    {
        return array_chunk($this->items, $size);
    }
}
""",
    "app/Support/Str.php": """<?php

namespace App\\Support;

class Str
{
    public static function match(string $pattern, string $subject): string
    {
        preg_match($pattern, $subject, $m);

        return $m[1] ?? $m[0] ?? '';
    }
}
""",
    "app/Http/Controllers/OrderController.php": """<?php

namespace App\\Http\\Controllers;

use App\\Support\\Items;
use App\\Support\\Str;

class OrderController
{
    public function index(Items $orders, ?string $sort = null)
    {
        $orders->each(fn ($order) => $order->touch());
        $code = Str::match('/(\\d+)/', "Order #{$orders->split(2)[0]}");

        return compact('code', 'sort');
    }

    public function legacy(array $rows, Items $extra = null) // BREAK:implicit_nullable
    {
        while (list($id, $row) = \\each($rows)) { // BREAK:each
            echo $id;
        }
    }
}
""",
    "resources/views/home.blade.php": "<h1>@each('row', $rows, 'row')</h1>\n<p>{{ $title }}</p>\n",
    "config/app.php": "<?php\n\nreturn [\n    'name' => 'Demo',\n    'debug' => false,\n];\n",
})

SYMFONY = Codebase("symfony", "8.1.31", {
    "public/index.php": "<?php\n\nuse App\\Kernel;\n\nreturn fn (array $context) => new Kernel($context['APP_ENV']);\n",
    "src/Entity/Status.php": """<?php

namespace App\\Entity;

enum Status: string
{
    case Open = 'open';
    case Closed = 'closed';

    public function label(): string
    {
        return match ($this) {
            self::Open => 'Open',
            self::Closed => 'Closed',
        };
    }
}
""",
    "src/Controller/HomeController.php": """<?php

declare(strict_types=1);

namespace App\\Controller;

use App\\Entity\\Status;

#[AsController]
final class HomeController
{
    public function __construct(private readonly array $rows = [], private ?Status $status = null)
    {
    }

    #[Route('/{page}', name: 'home')]
    public function __invoke(string $page = 'home', ?Status $status = null): string
    {
        return $status?->label() ?? <<<HTML
            <p class="each">{$this->rows['a']}</p>
            HTML . $page;
    }

    public function export(Status $status = null): string // BREAK:implicit_nullable
    {
        return utf8_encode($status?->label() ?? ''); // BREAK:utf8_encode
    }

    public function name(): string
    {
        return get_class(); // BREAK:get_class_noargs
    }
}
""",
})

# Drupal keeps PHP in .module, .inc, .install, .theme and .profile files, and writes NULL in capitals.
DRUPAL = Codebase("drupal", "7.4.33", {
    "index.php": "<?php\n\nuse Demo\\Kernel;\n\n$kernel = new Kernel('prod');\n$kernel->handle();\n",
    "modules/custom/guests/guests.module": """<?php

/**
 * Implements hook_help().
 */
function guests_help($route_name, array $options = NULL) { // BREAK:implicit_nullable
  return '<p>' . t('Each guest signs once.') . '</p>';
}
""",
    "modules/custom/guests/guests.admin.inc": """<?php

function guests_admin_rows(array $rows) {
  while (list($key, $row) = each($rows)) { // BREAK:each
    print $key;
  }
}
""",
    "modules/custom/guests/guests.install": """<?php

function guests_update_8001() {
  $callback = create_function('$a', 'return $a;'); // BREAK:create_function
  return $callback(1);
}
""",
    "themes/custom/plain/plain.theme": """<?php

function plain_preprocess_page(&$variables) {
  $variables['initial'] = $variables['name']{0}; // BREAK:curly_offset
  $variables['title'] = money_format('%i', 2); // BREAK:money_format
}
""",
})

JOOMLA = Codebase("joomla", "5.6.40", {
    "index.php": "<?php\ndefine('_JEXEC', 1);\nrequire_once __DIR__ . '/includes/framework.php';\n",
    "configuration.php": "<?php\nclass JConfig {\n\tpublic $offline = '0';\n\tpublic $sitename = 'Demo';\n}\n",
    "components/com_guests/guests.php": """<?php
defined('_JEXEC') or die;

$input = JFactory::getApplication()->input;
$task = $input->get('task', 'show');
$parts = split('\\\\.', $task); // BREAK:ereg
$data = array('raw' => $HTTP_RAW_POST_DATA); // BREAK:raw_post_data
""",
    "components/com_guests/views/list/tmpl/default.php": """<?php defined('_JEXEC') or die; ?>
<ul>
<?php foreach ($this->items as $i => $item) : ?>
  <li class="row<?php echo $i % 2; ?>"><?php echo $this->escape($item->name); ?></li>
<?php endforeach; ?>
</ul>
<?php echo (real) $this->total; // BREAK:real_cast ?>
""",
    "plugins/system/guests/guests.php": """<?php
class PlgSystemGuests extends JPlugin
{
\tprotected $app;

\tpublic function onAfterRender()
\t{
\t\t$body = $this->app->getBody();
\t\tif (eregi('<body', $body)) { // BREAK:ereg
\t\t\t$this->app->setBody($body);
\t\t}
\t}
}
""",
})

MAGENTO = Codebase("magento", "7.4.33", {
    "app/etc/env.php": "<?php\nreturn ['backend' => ['frontName' => 'admin']];\n",
    "app/code/Demo/Guests/registration.php":
        "<?php\n\\Demo\\Registrar::register('module', 'Demo_Guests', __DIR__);\n",
    "app/code/Demo/Guests/Model/Guest.php": """<?php
namespace Demo\\Guests\\Model;

class Guest
{
    /** @var string[] */
    private $names;

    public function __construct(
        array $names,
        \\Demo\\Logger $logger = null, // BREAK:implicit_nullable
        array $data = []
    ) {
        $this->names = $names;
    }

    public function initials()
    {
        $out = [];
        foreach ($this->names as $name) {
            $out[] = $name{0}; // BREAK:curly_offset
        }
        return $out;
    }
}
""",
    "app/code/Demo/Guests/view/frontend/templates/list.phtml": """<?php
/** @var \\Demo\\Guests\\Block\\ListBlock $block */
?>
<script type="text/x-magento-init">{"*": {"list": {"each": "split(',')"}}}</script>
<?php foreach ($block->getGuests() as $guest): ?>
    <span data-name="${guest}"><?= $block->escapeHtml($guest) ?></span>
<?php endforeach; ?>
<?php echo utf8_decode($block->getTitle()); // BREAK:utf8_encode ?>
""",
})

CODEIGNITER = Codebase("codeigniter", "5.6.40", {
    "index.php": "<?php\ndefine('ENVIRONMENT', 'production');\nrequire_once 'system/core/CodeIgniter.php';\n",
    "application/config/config.php": "<?php\ndefined('BASEPATH') OR exit;\n$config['base_url'] = 'http://example.test/';\n",
    "application/controllers/Guests.php": """<?php
defined('BASEPATH') OR exit('No direct script access allowed');

class Guests extends CI_Controller {

\tpublic function index()
\t{
\t\t$this->load->model('guest_model');
\t\t$data['guests'] = $this->guest_model->all();
\t\t$this->load->view('guests', $data);
\t}
}
""",
    "application/models/Guest_model.php": """<?php
class Guest_model extends CI_Model {

\tpublic function all()
\t{
\t\t$names = $this->db->get('guests')->result_array();
\t\treset($names);
\t\twhile (list(, $n) = each($names)) { // BREAK:each
\t\t\t$n['name'] = mysql_real_escape_string($n['name']); // BREAK:mysql_ext
\t\t}
\t\treturn $names;
\t}
}
""",
    "application/views/guests.php": "<p>Today's guests</p>\n<?php foreach ($guests as $g): ?>\n<b><?= $g['name'] ?></b>\n"
                                    "<?php endforeach ?>\n",
})

ALL = [PLAIN, WORDPRESS, BEDROCK, LARAVEL, SYMFONY, DRUPAL, JOOMLA, MAGENTO, CODEIGNITER]
