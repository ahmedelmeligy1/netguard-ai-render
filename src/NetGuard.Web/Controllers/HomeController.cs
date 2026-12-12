using Microsoft.AspNetCore.Mvc;

namespace NetGuard.Web.Controllers;

public class HomeController : Controller
{
    /// <summary>The frontend is plain HTML in wwwroot; the site root hands over to it.</summary>
    public IActionResult Index()
    {
        return Redirect("/index.html");
    }

    public IActionResult Error()
    {
        return View();
    }
}
