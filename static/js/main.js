// Main JavaScript for CortexBrokenBank
document.addEventListener('DOMContentLoaded', function() {
    
    // Initialize tooltips
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[data-bs-toggle="tooltip"]'));
    const tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });

    // Enhanced card hover effects
    const cards = document.querySelectorAll('.vulnerability-card, .feature-card');
    cards.forEach(card => {
        card.addEventListener('mouseenter', function() {
            this.style.transition = 'all 0.3s ease';
        });
    });

    // Removed lab functionality - application has built-in vulnerabilities

    // Vulnerability counter animation
    animateCounters();

    // Theme toggle functionality removed

    // Search functionality removed with lab system
});

// Security warning modal removed - no external lab links

// Lab monitoring functions removed

// Counter Animation
function animateCounters() {
    const counters = document.querySelectorAll('.stat-card .fw-bold');
    
    const observerOptions = {
        threshold: 0.7
    };

    const observer = new IntersectionObserver((entries) => {
        entries.forEach(entry => {
            if (entry.isIntersecting) {
                animateCounter(entry.target);
                observer.unobserve(entry.target);
            }
        });
    }, observerOptions);

    counters.forEach(counter => observer.observe(counter));
}

// Counts a stat card up from zero to the figure it shows, keeping what is
// around the number ("$24,567", "+12.5%"). A card that is not a figure
// ("Gold") is left as it is.
function animateCounter(element) {
    const original = element.textContent.trim();
    const match = original.match(/^([^0-9]*)([0-9][0-9,]*)(\.[0-9]+)?([^0-9]*)$/);
    if (!match) {
        return;
    }
    const prefix = match[1];
    const grouped = match[2].indexOf(',') !== -1;
    const decimals = match[3] ? match[3].length - 1 : 0;
    const suffix = match[4];
    const target = parseFloat(match[2].replace(/,/g, '') + (match[3] || ''));
    const format = (value) => prefix + value.toLocaleString('en-GB', {
        minimumFractionDigits: decimals,
        maximumFractionDigits: decimals,
        useGrouping: grouped,
    }) + suffix;
    const duration = 2000; // 2 seconds
    const step = target / (duration / 16); // 60 FPS
    const scale = Math.pow(10, decimals);
    let current = 0;

    const timer = setInterval(() => {
        current += step;
        if (!(current < target)) {
            element.textContent = original;
            clearInterval(timer);
        } else {
            element.textContent = format(Math.floor(current * scale) / scale);
        }
    }, 16);
}

// Theme toggle functionality removed - application uses fixed dark theme

// Lab search functionality removed

// Utility Functions
function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    notification.className = `alert alert-${type} alert-dismissible fade show position-fixed top-0 start-50 translate-middle-x mt-3`;
    notification.style.zIndex = '9999';
    notification.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;

    document.body.appendChild(notification);

    // Auto-remove after 5 seconds
    setTimeout(() => {
        if (document.body.contains(notification)) {
            notification.remove();
        }
    }, 5000);
}

// Error Handling
window.addEventListener('error', function(e) {
    console.error('JavaScript Error:', e.error);
    showNotification('An error occurred. Please refresh the page.', 'danger');
});

// Performance Monitoring
if ('performance' in window) {
    window.addEventListener('load', function() {
        setTimeout(function() {
            const perfData = performance.getEntriesByType('navigation')[0];
            console.log('Page Load Performance:', {
                loadTime: perfData.loadEventEnd - perfData.loadEventStart,
                domContentLoaded: perfData.domContentLoadedEventEnd - perfData.domContentLoadedEventStart,
                totalTime: perfData.loadEventEnd - perfData.startTime
            });
        }, 0);
    });
}

// Smooth scroll to services section
function scrollToServices() {
    document.getElementById('services').scrollIntoView({
        behavior: 'smooth'
    });
}

// Export functions for potential external use
window.GoCortexBrokenBank = {
    showNotification,
    scrollToServices
};
